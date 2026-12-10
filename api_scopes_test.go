package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// serviceToken requests a client_credentials token and returns the response.
func serviceToken(t *testing.T, srv *Server, clientID, secret, scope string) (int, map[string]any) {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {secret}}
	if scope != "" {
		form.Set("scope", scope)
	}
	w := do(t, srv, request{method: http.MethodPost, path: "/token", form: form})
	return w.Code, decodeJSON(t, w)
}

func introspect(t *testing.T, srv *Server, clientID, secret, token string) map[string]any {
	t.Helper()
	w := do(t, srv, request{method: http.MethodPost, path: "/introspect", form: url.Values{
		"client_id": {clientID}, "client_secret": {secret}, "token": {token}}})
	if w.Code != http.StatusOK {
		t.Fatalf("introspect: %d %s", w.Code, w.Body)
	}
	return decodeJSON(t, w)
}

func TestSetAppAPIScopesValidation(t *testing.T) {
	_, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	service, _, err := store.CreateClient("Service", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := store.CreateClient("SPA", testRedirect, false)
	if err != nil {
		t.Fatal(err)
	}

	if err := store.setAppAPIScopes(root.ID, service.ID, []string{"directory.read", "horizon.board.write"}); err != nil {
		t.Fatalf("set scopes: %v", err)
	}
	got, err := store.appAPIScopes(service.ID)
	if err != nil || strings.Join(got, " ") != "directory.read horizon.board.write" {
		t.Fatalf("stored scopes = %v, %v", got, err)
	}
	if n := auditCount(t, store, "client_api_scopes_updated", service.ID); n != 1 {
		t.Fatalf("audit count = %d, want 1", n)
	}

	if err := store.setAppAPIScopes(root.ID, service.ID, []string{"openid"}); err == nil {
		t.Fatal("user scope accepted as an API scope")
	}
	if err := store.setAppAPIScopes(root.ID, service.ID, []string{"admin.everything"}); err == nil {
		t.Fatal("unknown scope accepted")
	}
	if err := store.setAppAPIScopes(root.ID, public.ID, []string{"directory.read"}); err == nil {
		t.Fatal("public client given an API scope")
	}
	if err := store.setAppAPIScopes(root.ID, "missing", []string{"directory.read"}); err != ErrNotFound {
		t.Fatalf("missing client error = %v, want ErrNotFound", err)
	}
}

func TestClientCredentialsScopes(t *testing.T) {
	srv, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	service, secret, err := store.CreateClient("Scaena", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	inspector, inspectorSecret, err := store.CreateClient("Horizon", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.setAppAPIScopes(root.ID, service.ID, []string{"horizon.activity.write", "horizon.board.write", "directory.read"}); err != nil {
		t.Fatal(err)
	}

	// No scope requested: still a plain service token, as before.
	code, body := serviceToken(t, srv, service.ID, secret, "")
	if code != http.StatusOK {
		t.Fatalf("no-scope token: %d %v", code, body)
	}
	info := introspect(t, srv, inspector.ID, inspectorSecret, body["access_token"].(string))
	if info["active"] != true || info["scope"] != "" || info["aud"] != nil {
		t.Fatalf("no-scope introspection = %v", info)
	}

	// Allowed scopes for one API: the token carries them and the API's audience.
	code, body = serviceToken(t, srv, service.ID, secret, "horizon.board.write horizon.activity.write horizon.board.write")
	if code != http.StatusOK || body["scope"] != "horizon.board.write horizon.activity.write" {
		t.Fatalf("scoped token: %d %v", code, body)
	}
	info = introspect(t, srv, inspector.ID, inspectorSecret, body["access_token"].(string))
	if info["active"] != true || info["scope"] != "horizon.board.write horizon.activity.write" || info["aud"] != "horizon" {
		t.Fatalf("scoped introspection = %v", info)
	}

	for name, scope := range map[string]string{
		"unknown scope": "horizon.admin",
		"user scope":    "openid",
		"two APIs":      "directory.read horizon.board.write",
	} {
		code, body = serviceToken(t, srv, service.ID, secret, scope)
		if code != http.StatusBadRequest || body["error"] != "invalid_scope" {
			t.Errorf("%s: %d %v, want 400 invalid_scope", name, code, body)
		}
	}

	// A scope the client was not granted.
	if err := store.setAppAPIScopes(root.ID, service.ID, []string{"horizon.activity.write"}); err != nil {
		t.Fatal(err)
	}
	code, body = serviceToken(t, srv, service.ID, secret, "horizon.board.write")
	if code != http.StatusBadRequest || body["error"] != "invalid_scope" {
		t.Fatalf("ungranted scope: %d %v", code, body)
	}
}

func TestReducingAPIScopesRevokesServiceTokens(t *testing.T) {
	srv, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	service, secret, err := store.CreateClient("Scaena", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	inspector, inspectorSecret, err := store.CreateClient("Horizon", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.setAppAPIScopes(root.ID, service.ID, []string{"horizon.activity.write", "horizon.board.write"}); err != nil {
		t.Fatal(err)
	}
	_, body := serviceToken(t, srv, service.ID, secret, "horizon.board.write")
	token := body["access_token"].(string)

	// Adding a scope keeps existing tokens.
	if err := store.setAppAPIScopes(root.ID, service.ID, []string{"horizon.activity.write", "horizon.board.write", "directory.read"}); err != nil {
		t.Fatal(err)
	}
	if info := introspect(t, srv, inspector.ID, inspectorSecret, token); info["active"] != true {
		t.Fatalf("token revoked after adding a scope: %v", info)
	}
	// Removing any scope revokes the client's service tokens.
	if err := store.setAppAPIScopes(root.ID, service.ID, []string{"horizon.activity.write"}); err != nil {
		t.Fatal(err)
	}
	if info := introspect(t, srv, inspector.ID, inspectorSecret, token); info["active"] != false {
		t.Fatalf("token still active after scope removal: %v", info)
	}
}

func TestAppAPIScopesAdminForm(t *testing.T) {
	srv, store, _ := newTestServer(t)
	mustUser(t, store, "root@example.com", true)
	mustUser(t, store, "student@example.com", false)
	service, _, err := store.CreateClient("Horizon", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	cookie, csrf := login(t, srv, store, "root@example.com")
	path := "/admin/clients/" + service.ID + "/scopes"

	// The Apps page offers the API scopes for confidential apps.
	w := do(t, srv, request{method: http.MethodGet, path: "/admin/clients", cookie: cookie})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `action="`+path+`"`) ||
		!strings.Contains(w.Body.String(), `value="directory.read"`) {
		t.Fatalf("apps page lacks the API scopes form: %d", w.Code)
	}

	// Normal form submission: POST/redirect/GET.
	w = do(t, srv, request{method: http.MethodPost, path: path, cookie: cookie,
		form: url.Values{"csrf": {csrf}, "scope": {"directory.read"}}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/clients" {
		t.Fatalf("normal submit: %d %s", w.Code, w.Header().Get("Location"))
	}
	if got, _ := store.appAPIScopes(service.ID); strings.Join(got, " ") != "directory.read" {
		t.Fatalf("scopes after normal submit = %v", got)
	}

	// HTMX submission returns the updated app fragment; an empty set clears all scopes.
	w = do(t, srv, request{method: http.MethodPost, path: path, cookie: cookie, htmx: true,
		form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `id="app-`+service.ID+`"`) {
		t.Fatalf("htmx submit: %d %s", w.Code, w.Body)
	}
	if got, _ := store.appAPIScopes(service.ID); len(got) != 0 {
		t.Fatalf("scopes after clearing = %v", got)
	}

	// Invalid scope: 422 with the error, HTMX error swapped into #form-error.
	w = do(t, srv, request{method: http.MethodPost, path: path, cookie: cookie,
		form: url.Values{"csrf": {csrf}, "scope": {"bogus.scope"}}})
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid scope normal submit: %d", w.Code)
	}
	w = do(t, srv, request{method: http.MethodPost, path: path, cookie: cookie, htmx: true,
		form: url.Values{"csrf": {csrf}, "scope": {"bogus.scope"}}})
	if w.Code != http.StatusUnprocessableEntity || w.Header().Get("HX-Retarget") != "#form-error" {
		t.Fatalf("invalid scope htmx submit: %d %v", w.Code, w.Header())
	}

	// CSRF is required, and only super admins may change scopes.
	w = do(t, srv, request{method: http.MethodPost, path: path, cookie: cookie, form: url.Values{"scope": {"directory.read"}}})
	if w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF: %d", w.Code)
	}
	studentCookie, studentCSRF := login(t, srv, store, "student@example.com")
	w = do(t, srv, request{method: http.MethodPost, path: path, cookie: studentCookie,
		form: url.Values{"csrf": {studentCSRF}, "scope": {"directory.read"}}})
	if w.Code != http.StatusForbidden {
		t.Fatalf("non-admin change: %d", w.Code)
	}
}
