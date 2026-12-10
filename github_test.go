package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func mustConnectTestGitHub(t *testing.T, store *Store, users ...User) {
	t.Helper()
	for _, u := range users {
		if _, err := store.db.Exec(`UPDATE users SET github = ?, github_id = ? WHERE id = ?`, fmt.Sprintf("user%d", u.ID), u.ID, u.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGitHubProfileRequired(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "profile@example.com", false)
	if _, err := store.db.Exec(`INSERT INTO clients (id, name, redirect_uris, created_at) VALUES ('app', 'App', '["https://example.com/cb"]', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id) VALUES ('app', 'user', ?)`, user.ID); err != nil {
		t.Fatal(err)
	}
	allowed, reason, err := store.checkAppAccess(store.db, user.ID, "app")
	if err != nil || allowed || !strings.Contains(reason, "GitHub") {
		t.Fatalf("incomplete profile access = %v, %q, %v", allowed, reason, err)
	}
	if _, err := store.db.Exec(`UPDATE clients SET disabled_at = 1 WHERE id = 'app'`); err != nil {
		t.Fatal(err)
	}
	allowed, reason, err = store.checkAppAccess(store.db, user.ID, "app")
	if err != nil || allowed || !strings.Contains(reason, "disabled") {
		t.Fatalf("disabled app with incomplete profile = %v, %q, %v", allowed, reason, err)
	}
	cookie, csrf := login(t, srv, store, user.Email)
	w := do(t, srv, request{method: "POST", path: "/profile", cookie: cookie, form: url.Values{"csrf": {csrf}, "name": {""}}})
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid profile = %d: %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "POST", path: "/profile", cookie: cookie, htmx: true, form: url.Values{"csrf": {csrf}, "name": {""}}})
	if w.Code != http.StatusUnprocessableEntity || w.Header().Get("HX-Retarget") != "#form-error" {
		t.Fatalf("invalid HTMX profile = %d %v", w.Code, w.Header())
	}
	w = do(t, srv, request{method: "POST", path: "/profile", cookie: cookie, form: url.Values{"csrf": {csrf}, "name": {"New Name"}, "next": {"//evil.example"}}})
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/profile?") {
		t.Fatalf("save profile = %d %s", w.Code, w.Body)
	}
	updated, err := store.UserByID(user.ID)
	if err != nil || updated.Name != "New Name" {
		t.Fatalf("saved profile = %#v %v", updated, err)
	}
}

func TestGitHubEnforcedForAuthorizationAndTokens(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "person@example.com", false)
	client, _, err := store.CreateClient("App", testRedirect, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id) VALUES (?, 'user', ?)`, client.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	inspector, secret, err := store.CreateClient("Inspector", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	cookie, _ := login(t, srv, store, user.Email)
	authz := authorizeQuery(client.ID, nil)
	w := do(t, srv, request{method: "GET", path: authz, cookie: cookie})
	target, err := url.Parse(w.Header().Get("Location"))
	if err != nil || target.Path != "/profile" || target.Query().Get("next") != authz {
		t.Fatalf("profile redirect = %d %q", w.Code, w.Header().Get("Location"))
	}
	w = do(t, srv, request{method: "GET", path: authorizeQuery(client.ID, url.Values{"prompt": {"none"}}), cookie: cookie})
	if q := redirectParams(t, w, w.Code, http.StatusFound); q.Get("error") != "interaction_required" {
		t.Fatalf("silent authorization = %v", q)
	}
	mustConnectTestGitHub(t, store, user)
	now := time.Now()
	access, err := store.IssueToken(Token{Kind: "access", ClientID: client.ID, UserID: user.ID, Scope: "openid profile", IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	refresh, err := store.IssueToken(Token{Kind: "refresh", ClientID: client.ID, UserID: user.ID, Scope: "openid offline_access", IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`UPDATE users SET github = '', github_id = NULL WHERE id = ?`, user.ID); err != nil {
		t.Fatal(err)
	}
	w = do(t, srv, request{method: "POST", path: "/introspect", form: url.Values{"client_id": {inspector.ID}, "client_secret": {secret}, "token": {access}}})
	if decodeJSON(t, w)["active"] != false {
		t.Fatalf("introspection after disconnect: %s", w.Body)
	}
	w = do(t, srv, request{method: "POST", path: "/token", form: url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {client.ID}}})
	if w.Code != http.StatusBadRequest || decodeJSON(t, w)["error"] != "invalid_grant" {
		t.Fatalf("refresh after disconnect: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "GET", path: "/userinfo", header: authHeader(access)})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("userinfo after disconnect: %d %s", w.Code, w.Body)
	}
}

// Super admins run Keystone and its apps; they enter apps without
// connecting GitHub, which exists for students' work.
func TestSuperAdminEntersAppsWithoutGitHub(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "root@example.com", true)
	client, _, err := store.CreateClient("App", testRedirect, false)
	if err != nil {
		t.Fatal(err)
	}
	allowed, reason, err := store.checkAppAccess(store.db, admin.ID, client.ID)
	if err != nil || !allowed || !strings.Contains(reason, "Super admin") {
		t.Fatalf("super admin without GitHub = %v, %q, %v", allowed, reason, err)
	}
	cookie, _ := login(t, srv, store, admin.Email)
	w := do(t, srv, request{method: "GET", path: authorizeQuery(client.ID, nil), cookie: cookie})
	if q := redirectParams(t, w, w.Code, http.StatusFound); q.Get("code") == "" {
		t.Fatalf("authorization for super admin without GitHub = %v", q)
	}
	// The app being disabled still applies to them.
	if _, err := store.db.Exec(`UPDATE clients SET disabled_at = 1 WHERE id = ?`, client.ID); err != nil {
		t.Fatal(err)
	}
	if allowed, reason, _ := store.checkAppAccess(store.db, admin.ID, client.ID); allowed || !strings.Contains(reason, "disabled") {
		t.Fatalf("disabled app for super admin = %v, %q", allowed, reason)
	}
}

func TestGitHubChangesRevokeExistingGrants(t *testing.T) {
	for _, mode := range []string{"disconnect", "reconnect"} {
		t.Run(mode, func(t *testing.T) {
			srv, store, _ := newTestServer(t)
			user := mustUser(t, store, "person@example.com", true)
			admin := mustUser(t, store, "admin@example.com", true)
			mustConnectTestGitHub(t, store, user)
			cookie, _ := login(t, srv, store, user.Email)
			adminCookie, csrf := login(t, srv, store, admin.Email)
			client, _, err := store.CreateClient("App", testRedirect, false)
			if err != nil {
				t.Fatal(err)
			}
			inspector, secret, err := store.CreateClient("Inspector", testRedirect, true)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			access, err := store.IssueToken(Token{Kind: "access", ClientID: client.ID, UserID: user.ID, Scope: "openid",
				IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()})
			if err != nil {
				t.Fatal(err)
			}
			refresh, err := store.IssueToken(Token{Kind: "refresh", ClientID: client.ID, UserID: user.ID, Scope: "openid offline_access",
				IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()})
			if err != nil {
				t.Fatal(err)
			}
			code, err := store.CreateAuthCode(AuthCode{ClientID: client.ID, UserID: user.ID, RedirectURI: testRedirect,
				Scope: "openid", CodeChallenge: s256(testVerifier), ExpiresAt: now.Add(time.Hour).Unix()})
			if err != nil {
				t.Fatal(err)
			}
			epoch := int64(0)
			if mode == "disconnect" {
				path := "/admin/users/" + strconv.FormatInt(user.ID, 10) + "/github/disconnect"
				w := do(t, srv, request{method: "POST", path: path, cookie: adminCookie, form: url.Values{"csrf": {csrf}}})
				if w.Code != http.StatusSeeOther {
					t.Fatalf("disconnect: %d %s", w.Code, w.Body)
				}
				var grants int
				if err := store.db.QueryRow(`SELECT (SELECT count(*) FROM tokens WHERE user_id = ?) +
					(SELECT count(*) FROM auth_codes WHERE user_id = ?)`, user.ID, user.ID).Scan(&grants); err != nil || grants != 0 {
					t.Fatalf("disconnect left %d grants: %v", grants, err)
				}
				epoch = 1
			}
			if err := store.connectGitHub(user.ID, cookie, epoch, "newhandle", 100); err != nil {
				t.Fatal(err)
			}
			w := do(t, srv, request{method: "POST", path: "/introspect", form: url.Values{
				"client_id": {inspector.ID}, "client_secret": {secret}, "token": {access}}})
			if decodeJSON(t, w)["active"] != false {
				t.Fatalf("old access token active after %s: %s", mode, w.Body)
			}
			for _, form := range []url.Values{
				{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {client.ID}},
				{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {client.ID}, "redirect_uri": {testRedirect}, "code_verifier": {testVerifier}},
			} {
				w = do(t, srv, request{method: "POST", path: "/token", form: form})
				if w.Code != http.StatusBadRequest || decodeJSON(t, w)["error"] != "invalid_grant" {
					t.Fatalf("old grant after %s: %d %s", mode, w.Code, w.Body)
				}
			}
		})
	}
}

func TestGitHubConnectionSessionStateAndDisconnect(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "person@example.com", false)
	other := mustUser(t, store, "other@example.com", false)
	admin := mustUser(t, store, "admin@example.com", true)
	cookie, csrf := login(t, srv, store, user.Email)
	otherCookie, otherCSRF := login(t, srv, store, other.Email)
	adminCookie, adminCSRF := login(t, srv, store, admin.Email)

	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if r.PostFormValue("client_secret") != "secret" || r.PostFormValue("code") != "good" {
				t.Error("bad token request")
			}
			fmt.Fprint(w, `{"access_token":"fake-token"}`)
		case "/user":
			if r.Header.Get("Authorization") != "Bearer "+"fake-token" {
				t.Error("missing access token")
			}
			fmt.Fprint(w, `{"login":"Octocat","id":12345}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()
	srv.github = githubConfig{clientID: "client", clientSecret: "secret", authorizeURL: fake.URL + "/authorize",
		tokenURL: fake.URL + "/token", userURL: fake.URL + "/user", client: fake.Client()}
	start := func(cookie, csrf, next string, htmx bool) string {
		t.Helper()
		w := do(t, srv, request{method: "POST", path: "/github/connect", cookie: cookie, htmx: htmx,
			form: url.Values{"csrf": {csrf}, "next": {next}}})
		target := w.Header().Get("Location")
		if htmx {
			target = w.Header().Get("HX-Redirect")
		}
		u, err := url.Parse(target)
		if err != nil || u.Query().Get("state") == "" || u.Query().Get("scope") != "" {
			t.Fatalf("connect redirect = %q, %v", target, err)
		}
		return u.Query().Get("state")
	}
	state := start(cookie, csrf, "/authorize?client_id=app", false)
	callback := "/github/callback?code=good&state=" + url.QueryEscape(state)
	w := do(t, srv, request{method: "GET", path: callback, cookie: otherCookie})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("cross-session callback = %d", w.Code)
	}
	w = do(t, srv, request{method: "GET", path: callback, cookie: cookie})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/authorize?client_id=app" {
		t.Fatalf("callback = %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	updated, err := store.UserByID(user.ID)
	if err != nil || updated.GitHub != "Octocat" || updated.GitHubID == nil || *updated.GitHubID != 12345 {
		t.Fatalf("connected user = %#v %v", updated, err)
	}
	if w = do(t, srv, request{method: "GET", path: callback, cookie: cookie}); w.Code != http.StatusBadRequest {
		t.Fatalf("replayed callback = %d", w.Code)
	}
	state = start(otherCookie, otherCSRF, "//evil.example", true)
	w = do(t, srv, request{method: "GET", path: "/github/callback?code=good&state=" + state, cookie: otherCookie})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "already connected") {
		t.Fatalf("duplicate identity = %d %s", w.Code, w.Body)
	}
	state = start(cookie, csrf, "/", false)
	if _, err := store.db.Exec(`UPDATE github_oauth_states SET expires_at = ? WHERE state_hash = ?`, time.Now().Add(-time.Minute).Unix(), hashToken(state)); err != nil {
		t.Fatal(err)
	}
	if w = do(t, srv, request{method: "GET", path: "/github/callback?code=good&state=" + state, cookie: cookie}); w.Code != http.StatusBadRequest {
		t.Fatalf("expired state = %d", w.Code)
	}
	state = start(cookie, csrf, "/", false)
	path := "/admin/users/" + strconv.FormatInt(user.ID, 10) + "/github/disconnect"
	w = do(t, srv, request{method: "POST", path: path, cookie: adminCookie, form: url.Values{"csrf": {"bad"}}})
	if w.Code != http.StatusForbidden {
		t.Fatalf("disconnect without CSRF = %d", w.Code)
	}
	w = do(t, srv, request{method: "POST", path: path, cookie: adminCookie, htmx: true, form: url.Values{"csrf": {adminCSRF}}})
	if w.Code != http.StatusOK || w.Header().Get("HX-Redirect") == "" {
		t.Fatalf("disconnect = %d %s", w.Code, w.Body)
	}
	if w = do(t, srv, request{method: "GET", path: "/github/callback?code=good&state=" + state, cookie: cookie}); w.Code != http.StatusBadRequest {
		t.Fatalf("disconnected state = %d", w.Code)
	}
	updated, err = store.UserByID(user.ID)
	if err != nil || updated.GitHub != "" || updated.GitHubID != nil {
		t.Fatalf("disconnected user = %#v %v", updated, err)
	}
	if err := store.connectGitHub(user.ID, cookie, 1, "Octocat", 12345); err == nil {
		t.Fatal("in-flight connection succeeded after administrator disconnected the account")
	}
	mustConnectTestGitHub(t, store, user)
	if _, err := store.db.Exec(`UPDATE users SET github = 'USER1', github_id = 9999 WHERE id = ?`, other.ID); err == nil {
		t.Fatal("case-insensitive GitHub handle uniqueness was not enforced")
	}
	if _, err := store.db.Exec(`UPDATE users SET github = 'another', github_id = ? WHERE id = ?`, user.ID, other.ID); err == nil {
		t.Fatal("GitHub numeric ID uniqueness was not enforced")
	}
}
