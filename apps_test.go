package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAppManagement(t *testing.T) {
	srv, store, _ := newTestServer(t)
	mustUser(t, store, "root@example.com", true)
	cookie, csrf := login(t, srv, store, "root@example.com")
	create := url.Values{
		"csrf": {csrf}, "name": {"Portal"}, "redirect_uris": {"https://portal.example/callback"},
		"home_url": {"https://portal.example/"}, "description": {"Student portal"}, "type": {"public"},
	}
	w := do(t, srv, request{method: "POST", path: "/admin/clients", cookie: cookie, form: create})
	if w.Code != http.StatusCreated {
		t.Fatalf("create app: %d %s", w.Code, w.Body)
	}
	apps, err := store.ListClients()
	if err != nil || len(apps) != 1 {
		t.Fatalf("list apps: %+v %v", apps, err)
	}
	id := apps[0].ID
	page := do(t, srv, request{method: "GET", path: "/admin/clients", cookie: cookie})
	for _, text := range []string{"Apps", "Student portal", "https://portal.example/", "Edit"} {
		if !strings.Contains(page.Body.String(), text) {
			t.Errorf("app page missing %q: %s", text, page.Body)
		}
	}

	edit := url.Values{
		"csrf": {csrf}, "name": {"New name"}, "redirect_uris": {"https://new.example/callback\nhttp://localhost:3000/cb"},
		"home_url": {"https://new.example/"}, "description": {"Updated"},
	}
	path := "/admin/clients/" + id
	w = do(t, srv, request{method: "POST", path: path, cookie: cookie, form: edit})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/clients" {
		t.Fatalf("edit app: %d %s", w.Code, w.Body)
	}
	page = do(t, srv, request{method: "GET", path: "/admin/clients", cookie: cookie})
	for _, text := range []string{"New name", "https://new.example/callback", "https://new.example/", "Updated"} {
		if !strings.Contains(page.Body.String(), text) {
			t.Errorf("edited page missing %q", text)
		}
	}
	edit.Set("name", "HTMX name")
	w = do(t, srv, request{method: "POST", path: path, cookie: cookie, form: edit, htmx: true})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "HTMX name") || strings.Contains(w.Body.String(), "<!doctype") {
		t.Fatalf("htmx edit: %d %s", w.Code, w.Body)
	}
	for _, htmx := range []bool{false, true} {
		edit.Set("redirect_uris", "http://insecure.example/cb")
		w = do(t, srv, request{method: "POST", path: path, cookie: cookie, form: edit, htmx: htmx})
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "only allowed for localhost") {
			t.Errorf("invalid edit htmx=%v: %d %s", htmx, w.Code, w.Body)
		}
	}
	edit.Set("redirect_uris", "https://new.example/callback")
	edit.Set("home_url", "javascript:alert(1)")
	w = do(t, srv, request{method: "POST", path: path, cookie: cookie, form: edit})
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("invalid home URL: %d %s", w.Code, w.Body)
	}
	page = do(t, srv, request{method: "GET", path: "/admin/clients", cookie: cookie})
	if !strings.Contains(page.Body.String(), "HTMX name") || strings.Contains(page.Body.String(), "http://insecure.example/cb") {
		t.Fatalf("invalid edit persisted: %s", page.Body)
	}
	events, err := store.ListAuditEvents(100)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, event := range events {
		if event.TargetID == id && event.TargetType == "client" {
			counts[event.Action]++
		}
	}
	if counts["client_created"] != 1 || counts["client_updated"] != 2 {
		t.Errorf("app audit counts: %v", counts)
	}
	mustUser(t, store, "member@example.test", false)
	memberCookie, memberCSRF := login(t, srv, store, "member@example.test")
	edit.Set("csrf", memberCSRF)
	w = do(t, srv, request{method: "POST", path: path, cookie: memberCookie, form: edit})
	if w.Code != http.StatusForbidden {
		t.Errorf("non-admin edited app: %d", w.Code)
	}
}

func TestDisabledAppRevokesAndRejects(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "root@example.com", true)
	cookie, csrf := login(t, srv, store, user.Email)
	app, _, err := store.CreateClient("App", testRedirect, false)
	if err != nil {
		t.Fatal(err)
	}
	inspector, secret, err := store.CreateClient("Inspector", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	access, err := store.IssueToken(Token{Kind: "access", ClientID: app.ID, UserID: user.ID, Scope: "openid",
		IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	refresh, err := store.IssueToken(Token{Kind: "refresh", ClientID: app.ID, UserID: user.ID, Scope: "openid",
		IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	code, err := store.CreateAuthCode(AuthCode{ClientID: app.ID, UserID: user.ID, RedirectURI: testRedirect, ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	edit := url.Values{"csrf": {csrf}, "name": {"App"}, "redirect_uris": {testRedirect}, "disabled": {"on"}}
	w := do(t, srv, request{method: "POST", path: "/admin/clients/" + app.ID, cookie: cookie, form: edit, htmx: true})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "disabled") {
		t.Fatalf("disable app: %d %s", w.Code, w.Body)
	}
	if w = do(t, srv, request{method: "GET", path: authorizeQuery(app.ID, nil), cookie: cookie}); w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
		t.Errorf("authorize disabled app: %d %s", w.Code, w.Body)
	}
	for _, form := range []url.Values{
		{"client_id": {app.ID}, "grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {testRedirect}},
		{"client_id": {app.ID}, "grant_type": {"refresh_token"}, "refresh_token": {refresh}},
	} {
		w = do(t, srv, request{method: "POST", path: "/token", form: form})
		if w.Code != http.StatusUnauthorized || decodeJSON(t, w)["error"] != "invalid_client" {
			t.Errorf("disabled token request: %d %s", w.Code, w.Body)
		}
	}
	w = do(t, srv, request{method: "GET", path: "/userinfo", header: map[string]string{"Authorization": "Bearer " + access}})
	if w.Code != http.StatusUnauthorized {
		t.Errorf("disabled app userinfo: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "POST", path: "/introspect", form: url.Values{
		"client_id": {inspector.ID}, "client_secret": {secret}, "token": {access},
	}})
	if w.Code != http.StatusOK || decodeJSON(t, w)["active"] != false {
		t.Errorf("disabled app introspection: %d %s", w.Code, w.Body)
	}
	if _, err := store.IssueToken(Token{Kind: "access", ClientID: app.ID, UserID: user.ID, ExpiresAt: now.Add(time.Hour).Unix()}); err == nil {
		t.Error("issued token to disabled app")
	}
	if _, err := store.CreateAuthCode(AuthCode{ClientID: app.ID, UserID: user.ID, ExpiresAt: now.Add(time.Hour).Unix()}); err == nil {
		t.Error("issued authorization code to disabled app")
	}
	edit.Del("disabled")
	w = do(t, srv, request{method: "POST", path: "/admin/clients/" + app.ID, cookie: cookie, form: edit})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("enable app: %d %s", w.Code, w.Body)
	}
	if _, err := store.LookupToken(access, "access"); err == nil {
		t.Error("old token revived after re-enabling")
	}
	if _, err := store.ConsumeAuthCode(code); err == nil {
		t.Error("old authorization code revived after re-enabling")
	}
}

func TestAppAuditFailureRollsBack(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "root@example.com", true)
	cookie, csrf := login(t, srv, store, user.Email)
	app, _, err := store.CreateClient("App", testRedirect, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`CREATE TRIGGER fail_app_audit BEFORE INSERT ON audit_log
		BEGIN SELECT RAISE(FAIL, 'audit failed'); END`); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf": {csrf}, "name": {"Changed"}, "redirect_uris": {testRedirect}, "disabled": {"on"}}
	w := do(t, srv, request{method: "POST", path: "/admin/clients/" + app.ID, cookie: cookie, form: form})
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("audit failure: %d %s", w.Code, w.Body)
	}
	saved, err := store.appByID(app.ID)
	if err != nil || saved.Name != "App" || saved.Disabled {
		t.Fatalf("change was not rolled back: %+v %v", saved, err)
	}
	w = do(t, srv, request{method: "POST", path: "/admin/clients", cookie: cookie, form: form})
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("create audit failure: %d %s", w.Code, w.Body)
	}
	apps, err := store.listApps()
	if err != nil || len(apps) != 1 {
		t.Fatalf("create was not rolled back: %+v %v", apps, err)
	}
}
