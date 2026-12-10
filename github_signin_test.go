package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// fakeGitHub points srv at a fake GitHub that signs everyone in as login/id.
func fakeGitHub(t *testing.T, srv *Server, login string, id int64) {
	t.Helper()
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			fmt.Fprint(w, `{"access_token":"fake-token"}`)
		case "/user":
			fmt.Fprintf(w, `{"login":%q,"id":%d}`, login, id)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)
	srv.github = githubConfig{clientID: "client", clientSecret: "secret", authorizeURL: fake.URL + "/authorize",
		tokenURL: fake.URL + "/token", userURL: fake.URL + "/user", client: fake.Client()}
}

// startGitHub posts to a GitHub sign-in start endpoint and returns the state
// and the browser-binding cookie it set.
func startGitHub(t *testing.T, srv *Server, path string, form url.Values, htmx bool) (string, string) {
	t.Helper()
	w := do(t, srv, request{method: http.MethodPost, path: path, form: form, htmx: htmx})
	target := w.Header().Get("Location")
	if htmx {
		target = w.Header().Get("HX-Redirect")
	}
	u, err := url.Parse(target)
	if err != nil || u.Query().Get("state") == "" || u.Query().Get("redirect_uri") != testIssuer+"/github/callback" {
		t.Fatalf("%s redirect = %d %q", path, w.Code, target)
	}
	var browser string
	for _, c := range w.Result().Cookies() {
		if c.Name == githubLoginCookie {
			browser = c.Value
			if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.MaxAge <= 0 {
				t.Fatalf("binding cookie attributes = %+v", c)
			}
		}
	}
	if browser == "" {
		t.Fatalf("%s set no browser-binding cookie", path)
	}
	return u.Query().Get("state"), browser
}

func githubCallback(t *testing.T, srv *Server, state, browser, extra string) *httptest.ResponseRecorder {
	t.Helper()
	header := map[string]string{}
	if browser != "" {
		header["Cookie"] = githubLoginCookie + "=" + browser
	}
	return do(t, srv, request{method: http.MethodGet, path: "/github/callback?code=good&state=" + url.QueryEscape(state) + extra, header: header})
}

func sessionFrom(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie && c.MaxAge > 0 {
			return c.Value
		}
	}
	return ""
}

func TestGitHubSignIn(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "octo@example.com", false)
	if _, err := store.db.Exec(`UPDATE users SET github = 'Octocat', github_id = 12345 WHERE id = ?`, user.ID); err != nil {
		t.Fatal(err)
	}

	// Not configured: no button, and starting is refused.
	if page := do(t, srv, request{method: http.MethodGet, path: "/login"}).Body.String(); strings.Contains(page, "/login/github") {
		t.Fatal("login page offers GitHub when it is not configured")
	}
	if w := do(t, srv, request{method: http.MethodPost, path: "/login/github"}); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured start = %d", w.Code)
	}

	fakeGitHub(t, srv, "Octocat", 12345)
	if page := do(t, srv, request{method: http.MethodGet, path: "/login?next=/profile"}).Body.String(); !strings.Contains(page, `action="/login/github"`) {
		t.Fatal("login page lacks the GitHub button")
	}

	// Normal and HTMX starts; a callback without the browser cookie is refused (login CSRF).
	state, browser := startGitHub(t, srv, "/login/github", url.Values{"next": {"/profile"}}, false)
	if w := githubCallback(t, srv, state, "", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("callback without browser cookie = %d", w.Code)
	}
	state, browser = startGitHub(t, srv, "/login/github", url.Values{"next": {"/profile"}}, true)
	if w := githubCallback(t, srv, state, "wrong-browser", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("callback from another browser = %d", w.Code)
	}
	state, browser = startGitHub(t, srv, "/login/github", url.Values{"next": {"/profile"}}, false)
	w := githubCallback(t, srv, state, browser, "")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/profile" {
		t.Fatalf("sign-in callback = %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	cookie := sessionFrom(t, w)
	if cookie == "" {
		t.Fatal("no session cookie after GitHub sign-in")
	}
	if page := do(t, srv, request{method: http.MethodGet, path: "/", cookie: cookie}); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "octo@example.com") {
		t.Fatalf("dashboard after GitHub sign-in = %d", page.Code)
	}
	if got, _ := store.UserByID(user.ID); got.LastLoginAt == nil {
		t.Fatal("last sign-in not recorded")
	}
	// A replayed state is gone; it falls through to the profile-connect path,
	// which refuses it without a session. Either way no session is created.
	if w := githubCallback(t, srv, state, browser, ""); w.Code == http.StatusSeeOther || sessionFrom(t, w) != "" {
		t.Fatalf("replayed callback = %d", w.Code)
	}

	// Unsafe next is replaced; GitHub errors, unknown and disabled accounts are refused.
	state, browser = startGitHub(t, srv, "/login/github", url.Values{"next": {"//evil.example"}}, false)
	if w := githubCallback(t, srv, state, browser, ""); w.Header().Get("Location") != "/" {
		t.Fatalf("unsafe next redirect = %q", w.Header().Get("Location"))
	}
	state, browser = startGitHub(t, srv, "/login/github", nil, false)
	if w := githubCallback(t, srv, state, browser, "&error=access_denied"); w.Code != http.StatusUnauthorized || sessionFrom(t, w) != "" {
		t.Fatalf("GitHub error callback = %d", w.Code)
	}
	fakeGitHub(t, srv, "stranger", 999)
	state, browser = startGitHub(t, srv, "/login/github", nil, false)
	if w := githubCallback(t, srv, state, browser, ""); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "No active Keystone account") {
		t.Fatalf("unconnected GitHub = %d %s", w.Code, w.Body)
	}
	fakeGitHub(t, srv, "Octocat", 12345)
	if _, err := store.db.Exec(`UPDATE users SET status = 'disabled' WHERE id = ?`, user.ID); err != nil {
		t.Fatal(err)
	}
	state, browser = startGitHub(t, srv, "/login/github", nil, false)
	if w := githubCallback(t, srv, state, browser, ""); w.Code != http.StatusUnauthorized || sessionFrom(t, w) != "" {
		t.Fatalf("disabled account = %d", w.Code)
	}

	// Expired state.
	if _, err := store.db.Exec(`UPDATE users SET status = 'active' WHERE id = ?`, user.ID); err != nil {
		t.Fatal(err)
	}
	state, browser = startGitHub(t, srv, "/login/github", nil, false)
	if _, err := store.db.Exec(`UPDATE github_login_states SET expires_at = ?`, time.Now().Add(-time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if w := githubCallback(t, srv, state, browser, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("expired state = %d", w.Code)
	}
}

func TestInviteAcceptedWithGitHub(t *testing.T) {
	srv, store, _ := newTestServer(t)
	invited, err := store.createInvitedUser("new@example.com", "New Person")
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.createEmailToken(invited.ID, "invite", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fakeGitHub(t, srv, "newbie", 777)

	// The set-password page offers GitHub for invites (not for resets).
	page := do(t, srv, request{method: http.MethodGet, path: "/set-password?token=" + url.QueryEscape(token)}).Body.String()
	if !strings.Contains(page, `action="/set-password/github"`) {
		t.Fatal("invite page lacks Continue with GitHub")
	}
	if w := do(t, srv, request{method: http.MethodPost, path: "/set-password/github", form: url.Values{"token": {"bogus"}}}); w.Code != http.StatusGone {
		t.Fatalf("bad invite token = %d", w.Code)
	}

	// The GitHub account is already someone else's: the invite stays usable.
	taken := mustUser(t, store, "taken@example.com", false)
	if _, err := store.db.Exec(`UPDATE users SET github = 'newbie', github_id = 777 WHERE id = ?`, taken.ID); err != nil {
		t.Fatal(err)
	}
	state, browser := startGitHub(t, srv, "/set-password/github", url.Values{"token": {token}}, false)
	w := githubCallback(t, srv, state, browser, "")
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "already connected") {
		t.Fatalf("taken GitHub on invite = %d %s", w.Code, w.Body)
	}
	if u, _ := store.UserByID(invited.ID); u.Status != "invited" {
		t.Fatalf("invite consumed after conflict: %q", u.Status)
	}
	if _, err := store.db.Exec(`UPDATE users SET github = '', github_id = NULL WHERE id = ?`, taken.ID); err != nil {
		t.Fatal(err)
	}

	state, browser = startGitHub(t, srv, "/set-password/github", url.Values{"token": {token}}, true)
	w = githubCallback(t, srv, state, browser, "")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" || sessionFrom(t, w) == "" {
		t.Fatalf("invite with GitHub = %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	u, err := store.UserByID(invited.ID)
	if err != nil || u.Status != "active" || u.GitHub != "newbie" || u.GitHubID == nil || *u.GitHubID != 777 ||
		u.PasswordHash != "" || u.EmailVerifiedAt == nil {
		t.Fatalf("user after GitHub invite = %+v %v", u, err)
	}
	if _, err := store.peekEmailToken(token, "invite"); err != ErrNotFound {
		t.Fatal("invite token still usable")
	}

	// No password: password sign-in is refused, the dashboard says how to add one,
	// and a reset link sets one.
	w = do(t, srv, request{method: http.MethodPost, path: "/login", form: url.Values{"email": {"new@example.com"}, "password": {""}}})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("password sign-in without a password = %d", w.Code)
	}
	dash := do(t, srv, request{method: http.MethodGet, path: "/", cookie: sessionFrom(t, githubCallbackFresh(t, srv))}).Body.String()
	if strings.Contains(dash, `action="/account/password"`) || !strings.Contains(dash, "/forgot-password") {
		t.Fatal("dashboard offers Change password to an account without one")
	}
	reset, err := store.createEmailToken(invited.ID, "reset", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.setEmailPassword(reset, "brand-new-password"); err != nil {
		t.Fatal(err)
	}
	w = do(t, srv, request{method: http.MethodPost, path: "/login", form: url.Values{"email": {"new@example.com"}, "password": {"brand-new-password"}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("password sign-in after reset = %d", w.Code)
	}
}

// githubCallbackFresh signs the configured fake GitHub user in again.
func githubCallbackFresh(t *testing.T, srv *Server) *httptest.ResponseRecorder {
	t.Helper()
	state, browser := startGitHub(t, srv, "/login/github", nil, false)
	return githubCallback(t, srv, state, browser, "")
}

func TestGitHubSignInStartsAreLimitedPerIP(t *testing.T) {
	srv, _, _ := newTestServer(t)
	fakeGitHub(t, srv, "octo", 1)
	for i := 0; i < 30; i++ {
		if w := do(t, srv, request{method: http.MethodPost, path: "/login/github"}); w.Code != http.StatusSeeOther {
			t.Fatalf("start %d = %d", i+1, w.Code)
		}
	}
	w := do(t, srv, request{method: http.MethodPost, path: "/login/github"})
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("start 31 = %d", w.Code)
	}
}
