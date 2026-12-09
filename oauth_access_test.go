package main

import (
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func addTestUserAppGrant(t *testing.T, store *Store, clientID string, userID int64) {
	t.Helper()
	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id) VALUES (?, 'user', ?)`,
		clientID, userID); err != nil {
		t.Fatal(err)
	}
}

func auditCount(t *testing.T, store *Store, action, clientID string) int {
	t.Helper()
	var count int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = ? AND target_type = 'client' AND target_id = ?`,
		action, clientID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestAuthorizeRequiresAppGrantAndPreservesState(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "student@example.com", false)
	mustConnectTestGitHub(t, store, user)
	callback := testRedirect + "?existing=keep&state=registered"
	client, _, err := store.CreateClient("Course app", callback, false)
	if err != nil {
		t.Fatal(err)
	}
	cookie, _ := login(t, srv, store, user.Email)

	authz := authorizeQuery(client.ID, url.Values{"redirect_uri": {callback}})
	w := do(t, srv, request{method: http.MethodGet, path: authz, cookie: cookie})
	u, err := url.Parse(callback)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("error", "access_denied")
	q.Set("error_description", "The user is not authorized to access this application.")
	q.Set("state", "xyz")
	u.RawQuery = q.Encode()
	wantLink := `href="` + strings.ReplaceAll(html.EscapeString(u.String()), "+", "&#43;") + `">Back to Course app`
	if w.Code != http.StatusForbidden || w.Header().Get("Location") != "" ||
		!strings.Contains(w.Body.String(), wantLink) || !strings.Contains(w.Body.String(), "No access grant") {
		t.Fatalf("no-access response should stay local and preserve state: %d %q body=%s want-link=%s",
			w.Code, w.Header().Get("Location"), w.Body.String(), wantLink)
	}
	if got := auditCount(t, store, "app_access_denied", client.ID); got != 1 {
		t.Fatalf("denied authorization audit count = %d, want 1", got)
	}

	addTestUserAppGrant(t, store, client.ID, user.ID)
	w = do(t, srv, request{method: http.MethodGet, path: authz, cookie: cookie})
	if w.Code != http.StatusFound || !strings.Contains(w.Header().Get("Location"), "code=") {
		t.Fatalf("granted authorization: %d %q", w.Code, w.Header().Get("Location"))
	}
}

func TestRefreshDenialConsumesTokenAndAuditsAtomically(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "student@example.com", false)
	mustConnectTestGitHub(t, store, user)
	client, _, err := store.CreateClient("Course app", testRedirect, false)
	if err != nil {
		t.Fatal(err)
	}
	inspector, secret, err := store.CreateClient("Inspector", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	refresh, err := store.IssueToken(Token{Kind: "refresh", ClientID: client.ID, UserID: user.ID, Scope: "openid offline_access",
		IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}

	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {client.ID}}
	w := do(t, srv, request{method: http.MethodPost, path: "/token", form: form})
	if w.Code != http.StatusBadRequest || decodeJSON(t, w)["error"] != "invalid_grant" {
		t.Fatalf("unauthorized refresh: %d %s", w.Code, w.Body)
	}
	if _, err := store.LookupToken(refresh, "refresh"); err == nil {
		t.Fatal("denied refresh token remained active")
	}
	if got := auditCount(t, store, "app_access_denied", client.ID); got != 1 {
		t.Fatalf("denied refresh audit count = %d, want 1", got)
	}

	w = do(t, srv, request{method: http.MethodPost, path: "/introspect", form: url.Values{
		"client_id": {inspector.ID}, "client_secret": {secret}, "token": {refresh},
	}})
	if w.Code != http.StatusOK || decodeJSON(t, w)["active"] != false {
		t.Fatalf("consumed refresh introspection: %d %s", w.Code, w.Body)
	}
}

func TestIntrospectionRequiresAppGrantAndAuditsInactive(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "student@example.com", false)
	mustConnectTestGitHub(t, store, user)
	client, _, err := store.CreateClient("Course app", testRedirect, false)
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
	form := url.Values{"client_id": {inspector.ID}, "client_secret": {secret}, "token": {access}}

	w := do(t, srv, request{method: http.MethodPost, path: "/introspect", form: form})
	if w.Code != http.StatusOK || decodeJSON(t, w)["active"] != false {
		t.Fatalf("unauthorized introspection: %d %s", w.Code, w.Body)
	}
	if got := auditCount(t, store, "app_access_denied", client.ID); got != 1 {
		t.Fatalf("denied introspection audit count = %d, want 1", got)
	}

	addTestUserAppGrant(t, store, client.ID, user.ID)
	w = do(t, srv, request{method: http.MethodPost, path: "/introspect", form: form})
	if w.Code != http.StatusOK || decodeJSON(t, w)["active"] != true {
		t.Fatalf("granted introspection: %d %s", w.Code, w.Body)
	}
}

func TestDisabledAppRefusalsAreAudited(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "student@example.com", false)
	mustConnectTestGitHub(t, store, user)
	client, clientSecret, err := store.CreateClient("Course app", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	inspector, secret, err := store.CreateClient("Inspector", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	cookie, _ := login(t, srv, store, user.Email)
	now := time.Now()
	if _, err := store.db.Exec(`UPDATE clients SET disabled_at = ? WHERE id = ?`, now.Unix(), client.ID); err != nil {
		t.Fatal(err)
	}
	// Simulate a pre-existing token: current disable flows revoke tokens, but
	// introspection still needs to fail closed if one is encountered.
	raw := "disabled-app-access-token"
	if _, err := store.db.Exec(`INSERT INTO tokens
		(token_hash, kind, client_id, user_id, scope, auth_time, issued_at, expires_at)
		VALUES (?, 'access', ?, ?, 'openid', ?, ?, ?)`,
		hashToken(raw), client.ID, user.ID, now.Unix(), now.Unix(), now.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}

	w := do(t, srv, request{method: http.MethodGet, path: authorizeQuery(client.ID, nil), cookie: cookie})
	if w.Header().Get("Location") != "" || auditCount(t, store, "app_access_denied", client.ID) != 1 {
		t.Fatalf("disabled authorization refusal not audited: %d %q", w.Code, w.Header().Get("Location"))
	}
	w = do(t, srv, request{method: http.MethodPost, path: "/token", form: url.Values{
		"client_id": {client.ID}, "client_secret": {"wrong"}, "grant_type": {"refresh_token"}, "refresh_token": {"missing"},
	}})
	if w.Code != http.StatusUnauthorized || auditCount(t, store, "app_access_denied", client.ID) != 1 {
		t.Fatalf("unauthenticated disabled-client attempt should not be audited: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: http.MethodPost, path: "/token", form: url.Values{
		"client_id": {client.ID}, "client_secret": {clientSecret}, "grant_type": {"refresh_token"}, "refresh_token": {"missing"},
	}})
	if w.Code != http.StatusUnauthorized || auditCount(t, store, "app_access_denied", client.ID) != 2 {
		t.Fatalf("disabled refresh refusal not audited: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: http.MethodPost, path: "/introspect", form: url.Values{
		"client_id": {inspector.ID}, "client_secret": {secret}, "token": {raw},
	}})
	if w.Code != http.StatusOK || decodeJSON(t, w)["active"] != false ||
		auditCount(t, store, "app_access_denied", client.ID) != 3 {
		t.Fatalf("disabled introspection refusal not audited: %d %s", w.Code, w.Body)
	}
}

func TestIntrospectionServiceTokenRequiresEnabledApp(t *testing.T) {
	srv, store, _ := newTestServer(t)
	client, _, err := store.CreateClient("Service app", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	inspector, secret, err := store.CreateClient("Inspector", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token, err := store.IssueToken(Token{Kind: "access", ClientID: client.ID, Scope: "read",
		IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"client_id": {inspector.ID}, "client_secret": {secret}, "token": {token}}
	w := do(t, srv, request{method: http.MethodPost, path: "/introspect", form: form})
	if w.Code != http.StatusOK || decodeJSON(t, w)["active"] != true {
		t.Fatalf("active service-token introspection: %d %s", w.Code, w.Body)
	}

	if _, err := store.db.Exec(`UPDATE clients SET disabled_at = ? WHERE id = ?`, now.Unix(), client.ID); err != nil {
		t.Fatal(err)
	}
	w = do(t, srv, request{method: http.MethodPost, path: "/introspect", form: form})
	if w.Code != http.StatusOK || decodeJSON(t, w)["active"] != false {
		t.Fatalf("disabled service-token introspection: %d %s", w.Code, w.Body)
	}
	if got := auditCount(t, store, "app_access_denied", client.ID); got != 1 {
		t.Fatalf("disabled service-token audit count = %d, want 1", got)
	}
}
