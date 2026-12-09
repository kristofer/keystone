package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func appSetupHandler(srv *Server) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /admin/clients/{id}/secret", srv.requireSuperAdmin(srv.handleRotateAppSecret))
	m.HandleFunc("POST /admin/clients/{id}/setup-done", srv.requireSuperAdmin(srv.handleAppSetupDone))
	return m
}

func setupSecret(body string) string {
	const marker = "OIDC_CLIENT_SECRET="
	start := strings.Index(body, marker)
	if start < 0 {
		return ""
	}
	value := body[start+len(marker):]
	if end := strings.IndexAny(value, "\r\n<"); end >= 0 {
		value = value[:end]
	}
	return strings.TrimSpace(value)
}

func TestAppSetupPanelAndAcknowledgement(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "root@example.com", true)
	cookie, csrf := login(t, srv, store, user.Email)

	form := url.Values{
		"csrf": {csrf}, "name": {"Setup App"}, "redirect_uris": {"https://setup.example/callback"},
		"home_url": {"https://setup.example"}, "description": {"Setup test"}, "type": {"confidential"},
	}
	w := do(t, srv, request{method: "POST", path: "/admin/clients", cookie: cookie, form: form})
	if w.Code != http.StatusCreated {
		t.Fatalf("create app: %d %s", w.Code, w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("setup response is cacheable: %v", w.Header())
	}
	for _, want := range []string{
		testIssuer, testIssuer + "/.well-known/openid-configuration", "OIDC_CLIENT_ID=",
		"OIDC_CLIENT_SECRET=", "OIDC_REDIRECT_URL=https://setup.example/callback",
		"OIDC_SCOPES=openid profile email cohorts", "I've saved the secret", `data-copy-target="client-secret-`,
	} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("setup panel missing %q: %s", want, w.Body)
		}
		if strings.Contains(w.Body.String(), "Register app") {
			t.Fatal("setup acknowledgement page still exposes app registration")
		}
	}
	apps, err := store.listApps()
	if err != nil || len(apps) != 1 {
		t.Fatalf("list apps: %+v %v", apps, err)
	}
	app := apps[0]
	secret := setupSecret(w.Body.String())
	if secret == "" || app.SecretHash != hashToken(secret) {
		t.Fatalf("secret was not stored as a hash: secret=%q hash=%q", secret, app.SecretHash)
	}
	page := do(t, srv, request{method: "GET", path: "/admin/clients", cookie: cookie})
	if strings.Contains(page.Body.String(), app.SecretHash) || strings.Contains(page.Body.String(), "OIDC_CLIENT_SECRET=") {
		t.Fatalf("one-time setup information reappeared on app list: %s", page.Body)
	}

	ackForm := url.Values{"csrf": {csrf}, "saved": {"on"}}
	ackHandler := appSetupHandler(srv)
	w = do(t, ackHandler, request{method: "POST", path: "/admin/clients/" + app.ID + "/setup-done", cookie: cookie, form: ackForm})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/clients" {
		t.Fatalf("acknowledge setup: %d %s", w.Code, w.Body)
	}
	w = do(t, ackHandler, request{method: "POST", path: "/admin/clients/" + app.ID + "/setup-done", cookie: cookie,
		form: url.Values{"csrf": {csrf}}, htmx: true})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(strings.ToLower(w.Body.String()), "confirm") {
		t.Fatalf("invalid setup acknowledgement: %d %s", w.Code, w.Body)
	}
	w = do(t, ackHandler, request{method: "POST", path: "/admin/clients/" + app.ID + "/setup-done", cookie: cookie,
		form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(strings.ToLower(w.Body.String()), "confirm") {
		t.Fatalf("invalid normal setup acknowledgement: %d %s", w.Code, w.Body)
	}
	w = do(t, ackHandler, request{method: "POST", path: "/admin/clients/" + app.ID + "/setup-done", cookie: cookie, form: ackForm, htmx: true})
	if w.Code != http.StatusOK || w.Header().Get("HX-Redirect") != "/admin/clients" {
		t.Fatalf("HTMX acknowledgement: %d %v %s", w.Code, w.Header(), w.Body)
	}
}

func TestAppSetupHTMXCreateAndInvalidInput(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "root@example.com", true)
	cookie, csrf := login(t, srv, store, user.Email)
	form := url.Values{
		"csrf": {csrf}, "name": {"HTMX Setup"}, "redirect_uris": {"https://htmx.example/callback"},
		"type": {"confidential"},
	}
	w := do(t, srv, request{method: "POST", path: "/admin/clients", cookie: cookie, form: form, htmx: true})
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "<!doctype") {
		t.Fatalf("HTMX create: %d %s", w.Code, w.Body)
	}
	secret := setupSecret(w.Body.String())
	if secret == "" || !strings.Contains(w.Body.String(), testIssuer+"/.well-known/openid-configuration") ||
		!strings.Contains(w.Body.String(), "OIDC_CLIENT_ID=") {
		t.Fatalf("HTMX create omitted setup details: %s", w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("HTMX setup response is cacheable: %v", w.Header())
	}
	if !strings.Contains(w.Body.String(), "data-copy-target=") {
		t.Errorf("HTMX setup panel has no copy button: %s", w.Body)
	}
	apps, err := store.listApps()
	if err != nil || len(apps) != 1 || apps[0].SecretHash != hashToken(secret) {
		t.Fatalf("HTMX setup secret was not hashed: apps=%+v err=%v", apps, err)
	}

	for _, htmx := range []bool{false, true} {
		invalidForm := url.Values{"csrf": {csrf}, "name": {"Invalid"}, "redirect_uris": {"http://insecure.example/callback"}}
		w = do(t, srv, request{method: "POST", path: "/admin/clients", cookie: cookie, form: invalidForm, htmx: htmx})
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "only allowed for localhost") {
			t.Errorf("invalid create htmx=%v: %d %s", htmx, w.Code, w.Body)
		}
	}
	apps, err = store.listApps()
	if err != nil || len(apps) != 1 {
		t.Fatalf("invalid app creation persisted: apps=%+v err=%v", apps, err)
	}
}

func TestRotateAppSecretRequiresMeaningfulConfirmation(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "root@example.com", true)
	cookie, csrf := login(t, srv, store, user.Email)
	app, oldSecret, err := store.createApp(user.ID, "Rotate App", testRedirect, "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	handler := appSetupHandler(srv)
	path := "/admin/clients/" + app.ID + "/secret"
	form := url.Values{"csrf": {csrf}}

	for _, htmx := range []bool{false, true} {
		w := do(t, handler, request{method: "POST", path: path, cookie: cookie, form: form, htmx: htmx})
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(strings.ToLower(w.Body.String()), "old secret") {
			t.Errorf("missing confirmation htmx=%v: %d %s", htmx, w.Code, w.Body)
		}
	}
	saved, err := store.appByID(app.ID)
	if err != nil || saved.SecretHash != hashToken(oldSecret) {
		t.Fatalf("secret changed without confirmation: %v", err)
	}

	form.Set("confirm", "on")
	for _, htmx := range []bool{false, true} {
		w := do(t, handler, request{method: "POST", path: path, cookie: cookie, form: form, htmx: htmx})
		if w.Code != http.StatusOK {
			t.Fatalf("rotate htmx=%v: %d %s", htmx, w.Code, w.Body)
		}
		if !strings.Contains(w.Body.String(), "shown only once") || !strings.Contains(w.Body.String(), "old secret stops working immediately") {
			t.Errorf("rotation response lacks one-time warning htmx=%v: %s", htmx, w.Body)
		}
		if htmx && strings.Contains(w.Body.String(), "<!doctype") {
			t.Errorf("HTMX rotation returned full page: %s", w.Body)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("rotation response is cacheable: %v", w.Header())
		}
		if !strings.Contains(w.Body.String(), "I've saved the new secret") {
			t.Errorf("rotation response has no acknowledgement gate: %s", w.Body)
		}
		rotatedSecret := setupSecret(w.Body.String())
		if rotatedSecret == "" || rotatedSecret == oldSecret {
			t.Errorf("rotation did not return a new secret htmx=%v", htmx)
			continue
		}
		saved, err = store.appByID(app.ID)
		if err != nil || saved.SecretHash != hashToken(rotatedSecret) || saved.SecretHash == hashToken(oldSecret) {
			t.Errorf("rotated secret was not persisted as its hash: %v", err)
		}
		var auditDetail string
		err = store.db.QueryRow(`SELECT detail FROM audit_log WHERE action = 'client_secret_rotated' AND target_id = ? ORDER BY id DESC LIMIT 1`, app.ID).Scan(&auditDetail)
		if err != nil || strings.Contains(auditDetail, rotatedSecret) {
			t.Errorf("rotation audit leaked the secret: detail=%q err=%v", auditDetail, err)
		}
	}
}

func TestAppSetupAssetsServed(t *testing.T) {
	srv, _, _ := newTestServer(t)
	for path, marker := range map[string]string{
		"/static/app-setup.js":  "navigator.clipboard.writeText",
		"/static/app-setup.css": "app-setup-pending",
	} {
		w := do(t, srv, request{method: "GET", path: path})
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), marker) {
			t.Errorf("asset %s: %d %s", path, w.Code, w.Body)
		}
	}
}

func TestRotateAppSecretRejectsPublicApp(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "root@example.com", true)
	cookie, csrf := login(t, srv, store, user.Email)
	app, _, err := store.createApp(user.ID, "Public App", testRedirect, "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	w := do(t, appSetupHandler(srv), request{method: "POST", path: "/admin/clients/" + app.ID + "/secret", cookie: cookie,
		form: url.Values{"csrf": {csrf}, "confirm": {"on"}}, htmx: true})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(strings.ToLower(w.Body.String()), "public") {
		t.Fatalf("rotate public app: %d %s", w.Code, w.Body)
	}
}

func TestRotateAppSecretRequiresSuperAdmin(t *testing.T) {
	srv, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	app, _, err := store.createApp(root.ID, "Rotate App", testRedirect, "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	user := mustUser(t, store, "member@example.test", false)
	cookie, csrf := login(t, srv, store, user.Email)
	w := do(t, appSetupHandler(srv), request{method: "POST", path: "/admin/clients/" + app.ID + "/secret", cookie: cookie,
		form: url.Values{"csrf": {csrf}, "confirm": {"on"}}})
	if w.Code != http.StatusForbidden {
		t.Fatalf("non-admin secret rotation: %d %s", w.Code, w.Body)
	}
}
