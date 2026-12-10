package main

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

type endSessionFixture struct {
	srv    *Server
	store  *Store
	user   User
	client Client
}

func newEndSessionFixture(t *testing.T) endSessionFixture {
	t.Helper()
	srv, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	user := mustUser(t, store, "sam@example.com", false)
	client, _, err := store.CreateClient("Horizon", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.updateApp(root.ID, client.ID, "Horizon", testRedirect, "", "", false,
		"https://learn.example/signed-out\nhttp://localhost:7000/bye"); err != nil {
		t.Fatal(err)
	}
	return endSessionFixture{srv: srv, store: store, user: user, client: client}
}

// idTokenFor signs an ID token as Keystone would issue one.
func (f endSessionFixture) idTokenFor(t *testing.T, userID int64, aud string, exp time.Time) string {
	t.Helper()
	tok, err := signJWT(f.srv.key, f.srv.kid, map[string]any{
		"iss": testIssuer, "sub": strconv.FormatInt(userID, 10), "aud": aud,
		"iat": exp.Add(-time.Hour).Unix(), "exp": exp.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func signedIn(t *testing.T, f endSessionFixture, cookie string) bool {
	t.Helper()
	return do(t, f.srv, request{method: http.MethodGet, path: "/", cookie: cookie}).Code == http.StatusOK
}

func clearedSessionCookie(t *testing.T, w interface{ Result() *http.Response }) bool {
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie && c.MaxAge < 0 {
			return true
		}
	}
	return false
}

func TestEndSessionDiscoveryAndClientSettings(t *testing.T) {
	f := newEndSessionFixture(t)
	disco := decodeJSON(t, do(t, f.srv, request{method: http.MethodGet, path: "/.well-known/openid-configuration"}))
	if disco["end_session_endpoint"] != testIssuer+"/end-session" {
		t.Fatalf("end_session_endpoint = %v", disco["end_session_endpoint"])
	}
	app, err := f.store.appByID(f.client.ID)
	if err != nil || strings.Join(app.PostLogoutURIs, " ") != "https://learn.example/signed-out http://localhost:7000/bye" {
		t.Fatalf("stored post-logout URIs = %v %v", app.PostLogoutURIs, err)
	}

	// The edit form saves them (normal form), and rejects bad ones.
	cookie, csrf := login(t, f.srv, f.store, "root@example.com")
	path := "/admin/clients/" + f.client.ID
	form := url.Values{"csrf": {csrf}, "name": {"Horizon"}, "redirect_uris": {testRedirect},
		"post_logout_redirect_uris": {"https://learn.example/bye"}}
	if w := do(t, f.srv, request{method: http.MethodPost, path: path, cookie: cookie, form: form}); w.Code != http.StatusSeeOther {
		t.Fatalf("save post-logout URIs: %d %s", w.Code, w.Body)
	}
	if app, _ = f.store.appByID(f.client.ID); strings.Join(app.PostLogoutURIs, " ") != "https://learn.example/bye" {
		t.Fatalf("after edit = %v", app.PostLogoutURIs)
	}
	form.Set("post_logout_redirect_uris", "http://evil.example/bye")
	if w := do(t, f.srv, request{method: http.MethodPost, path: path, cookie: cookie, form: form}); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("insecure post-logout URI: %d", w.Code)
	}
	page := do(t, f.srv, request{method: http.MethodGet, path: "/admin/clients", cookie: cookie}).Body.String()
	if !strings.Contains(page, `name="post_logout_redirect_uris"`) {
		t.Fatal("edit form lacks post-sign-out URIs")
	}
}

func TestEndSessionWithHintSignsOutAndRedirects(t *testing.T) {
	f := newEndSessionFixture(t)
	cookie, _ := login(t, f.srv, f.store, "sam@example.com")
	// An expired hint is still accepted (it only identifies the session).
	hint := f.idTokenFor(t, f.user.ID, f.client.ID, time.Now().Add(-time.Hour))
	q := url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {"https://learn.example/signed-out"}, "state": {"abc 123"}}
	w := do(t, f.srv, request{method: http.MethodGet, path: "/end-session?" + q.Encode(), cookie: cookie})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://learn.example/signed-out?state=abc+123" {
		t.Fatalf("end session: %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	if !clearedSessionCookie(t, w) || signedIn(t, f, cookie) {
		t.Fatal("session survived end-session")
	}

	// Signed out already: still redirects to a registered URI; no URI shows a page.
	q.Del("state")
	w = do(t, f.srv, request{method: http.MethodGet, path: "/end-session?" + q.Encode()})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://learn.example/signed-out" {
		t.Fatalf("signed-out redirect: %d %q", w.Code, w.Header().Get("Location"))
	}
	w = do(t, f.srv, request{method: http.MethodGet, path: "/end-session"})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "signed out") {
		t.Fatalf("signed-out page: %d", w.Code)
	}
}

func TestEndSessionWithoutHintAsksFirst(t *testing.T) {
	f := newEndSessionFixture(t)
	cookie, csrf := login(t, f.srv, f.store, "sam@example.com")
	q := url.Values{"client_id": {f.client.ID}, "post_logout_redirect_uri": {"http://localhost:7000/bye"}, "state": {"s1"}}

	// No hint: a confirmation page, nothing ended yet.
	w := do(t, f.srv, request{method: http.MethodGet, path: "/end-session?" + q.Encode(), cookie: cookie})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `action="/end-session"`) || !signedIn(t, f, cookie) {
		t.Fatalf("confirmation page: %d", w.Code)
	}
	// A hint for someone else also asks.
	q.Set("id_token_hint", f.idTokenFor(t, 999, f.client.ID, time.Now().Add(time.Hour)))
	if w := do(t, f.srv, request{method: http.MethodGet, path: "/end-session?" + q.Encode(), cookie: cookie}); w.Code != http.StatusOK || !signedIn(t, f, cookie) {
		t.Fatalf("other user's hint: %d", w.Code)
	}
	q.Del("id_token_hint")

	// Confirming needs the session's CSRF token.
	form := url.Values{"client_id": {f.client.ID}, "post_logout_redirect_uri": {"http://localhost:7000/bye"}, "state": {"s1"}}
	if w := do(t, f.srv, request{method: http.MethodPost, path: "/end-session", cookie: cookie, form: form}); w.Code != http.StatusForbidden || !signedIn(t, f, cookie) {
		t.Fatalf("confirm without CSRF: %d", w.Code)
	}
	form.Set("csrf", csrf)
	w = do(t, f.srv, request{method: http.MethodPost, path: "/end-session", cookie: cookie, form: form})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "http://localhost:7000/bye?state=s1" || signedIn(t, f, cookie) {
		t.Fatalf("confirmed sign-out: %d %q", w.Code, w.Header().Get("Location"))
	}
}

func TestEndSessionRejectsBadRequests(t *testing.T) {
	f := newEndSessionFixture(t)
	cookie, _ := login(t, f.srv, f.store, "sam@example.com")
	other, _, err := f.store.CreateClient("Other", testRedirect, false)
	if err != nil {
		t.Fatal(err)
	}
	good := f.idTokenFor(t, f.user.ID, f.client.ID, time.Now().Add(time.Hour))
	tampered := good[:len(good)-4] + "AAAA"
	for name, q := range map[string]url.Values{
		"unregistered URI":    {"client_id": {f.client.ID}, "post_logout_redirect_uri": {"https://evil.example/"}},
		"URI without client":  {"post_logout_redirect_uri": {"https://learn.example/signed-out"}},
		"URI of other client": {"client_id": {other.ID}, "post_logout_redirect_uri": {"https://learn.example/signed-out"}},
		"unknown client":      {"client_id": {"nope"}},
		"tampered hint":       {"id_token_hint": {tampered}},
		"hint/client clash":   {"id_token_hint": {good}, "client_id": {other.ID}},
	} {
		w := do(t, f.srv, request{method: http.MethodGet, path: "/end-session?" + q.Encode(), cookie: cookie})
		if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
			t.Errorf("%s: %d %q", name, w.Code, w.Header().Get("Location"))
		}
		if !signedIn(t, f, cookie) {
			t.Fatalf("%s ended the session", name)
		}
	}
}
