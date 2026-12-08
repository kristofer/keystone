package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestUserManagement(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "root@example.com", true)
	target := mustUser(t, store, "target@example.com", false)
	cookie, csrf := login(t, srv, store, admin.Email)
	base := fmt.Sprintf("/admin/users/%d", target.ID)

	w := do(t, srv, request{method: "GET", path: base, cookie: cookie})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "active") {
		t.Fatalf("new user detail: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "POST", path: base + "/edit", cookie: cookie,
		form: url.Values{"csrf": {csrf}, "email": {"not-an-email"}, "name": {"Name"}}})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "valid email") {
		t.Fatalf("invalid normal edit: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "POST", path: base + "/edit", cookie: cookie, htmx: true,
		form: url.Values{"csrf": {csrf}, "email": {"not-an-email"}, "name": {"Name"}}})
	if w.Code != http.StatusUnprocessableEntity || w.Header().Get("HX-Retarget") != "#form-error" {
		t.Fatalf("invalid HTMX edit: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "POST", path: base + "/edit", cookie: cookie,
		form: url.Values{"csrf": {csrf}, "email": {"changed@example.com"}, "name": {"Changed"}}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != base {
		t.Fatalf("normal edit: %d %s", w.Code, w.Body)
	}
	updated, err := store.UserByID(target.ID)
	if err != nil || updated.Email != "changed@example.com" || updated.Name != "Changed" {
		t.Fatalf("edit not persisted: %+v %v", updated, err)
	}
	w = do(t, srv, request{method: "POST", path: base + "/edit", cookie: cookie, htmx: true,
		form: url.Values{"csrf": {csrf}, "email": {"changed@example.com"}, "name": {"HTMX Name"}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "HTMX Name") {
		t.Fatalf("HTMX edit: %d %s", w.Code, w.Body)
	}

	targetCookie, _ := login(t, srv, store, "changed@example.com")
	loggedIn, err := store.UserByID(target.ID)
	if err != nil || loggedIn.LastLoginAt == nil || loggedIn.Status != "active" {
		t.Fatalf("login timestamp not recorded: %+v %v", loggedIn, err)
	}
	client, _, err := store.CreateClient("Client", "https://app.example/callback", true)
	if err != nil {
		t.Fatal(err)
	}
	refresh, err := store.IssueToken(Token{Kind: "refresh", ClientID: client.ID, UserID: target.ID, ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	access, err := store.IssueToken(Token{Kind: "access", ClientID: client.ID, UserID: target.ID, ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	code, err := store.CreateAuthCode(AuthCode{ClientID: client.ID, UserID: target.ID, ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	w = do(t, srv, request{method: "POST", path: base + "/disable", cookie: cookie, htmx: true, form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "disabled") {
		t.Fatalf("disable HTMX: %d %s", w.Code, w.Body)
	}
	if _, err := store.SessionByToken(targetCookie); err != ErrNotFound {
		t.Fatalf("session not revoked: %v", err)
	}
	if _, err := store.LookupToken(access, "access"); err != ErrNotFound {
		t.Fatalf("token not revoked: %v", err)
	}
	if _, err := store.ConsumeRefreshToken(refresh, client.ID); err != ErrNotFound {
		t.Fatalf("refresh token not revoked: %v", err)
	}
	if _, err := store.IssueToken(Token{Kind: "access", ClientID: client.ID, UserID: target.ID, ExpiresAt: time.Now().Add(time.Hour).Unix()}); err != ErrNotFound {
		t.Fatalf("issued token for disabled user: %v", err)
	}
	if _, err := store.ConsumeAuthCode(code); err != ErrNotFound {
		t.Fatalf("code not revoked: %v", err)
	}
	w = do(t, srv, request{method: "POST", path: "/login", form: url.Values{"email": {"changed@example.com"}, "password": {"password123"}}})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("disabled login: %d", w.Code)
	}
	w = do(t, srv, request{method: "POST", path: base + "/delete", cookie: cookie, form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("delete signed-in user: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "POST", path: base + "/enable", cookie: cookie, form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("enable: %d %s", w.Code, w.Body)
	}
	login(t, srv, store, "changed@example.com")
	if _, err := store.LookupToken(access, "access"); err != ErrNotFound {
		t.Fatalf("re-enabling restored revoked token: %v", err)
	}

	fresh := mustUser(t, store, "fresh@example.com", false)
	w = do(t, srv, request{method: "POST", path: fmt.Sprintf("/admin/users/%d/delete", fresh.ID), cookie: cookie,
		form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/users" {
		t.Fatalf("delete invited: %d %s", w.Code, w.Body)
	}
	if _, err := store.UserByID(fresh.ID); err != ErrNotFound {
		t.Fatalf("deleted user still exists: %v", err)
	}
	freshHTMX := mustUser(t, store, "fresh-htmx@example.com", false)
	w = do(t, srv, request{method: "POST", path: fmt.Sprintf("/admin/users/%d/delete", freshHTMX.ID), cookie: cookie, htmx: true,
		form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusOK || w.Header().Get("HX-Redirect") != "/admin/users" {
		t.Fatalf("HTMX delete: %d %s", w.Code, w.Body)
	}
}

func TestUserManagementSafety(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "admin@example.com", true)
	other := mustUser(t, store, "other@example.com", false)
	cookie, csrf := login(t, srv, store, admin.Email)
	base := fmt.Sprintf("/admin/users/%d", other.ID)
	otherCookie, otherCSRF := login(t, srv, store, other.Email)
	w := do(t, srv, request{method: "POST", path: base + "/disable", cookie: otherCookie, form: url.Values{"csrf": {otherCSRF}}})
	if w.Code != http.StatusForbidden {
		t.Fatalf("non-admin management: %d", w.Code)
	}
	w = do(t, srv, request{method: "POST", path: base + "/disable", cookie: cookie})
	if w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF: %d", w.Code)
	}
	w = do(t, srv, request{method: "POST", path: fmt.Sprintf("/admin/users/%d/disable", admin.ID), cookie: cookie,
		form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("disabled last active superadmin: %d %s", w.Code, w.Body)
	}
	legacy := mustUser(t, store, "legacy@example.com", false)
	if _, err := store.db.Exec(`UPDATE users SET login_history_known = 0 WHERE id = ?`, legacy.ID); err != nil {
		t.Fatal(err)
	}
	w = do(t, srv, request{method: "POST", path: fmt.Sprintf("/admin/users/%d/delete", legacy.ID), cookie: cookie, htmx: true,
		form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusUnprocessableEntity || w.Header().Get("HX-Retarget") != "#form-error" {
		t.Fatalf("delete unknown login history: %d %s", w.Code, w.Body)
	}
	invite := mustUser(t, store, "invite@example.com", false)
	if _, err := store.db.Exec(`UPDATE users SET status = 'invited' WHERE id = ?`, invite.ID); err != nil {
		t.Fatal(err)
	}
	w = do(t, srv, request{method: "POST", path: "/login", form: url.Values{"email": {invite.Email}, "password": {"password123"}}})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("invited account signed in: %d", w.Code)
	}
	w = do(t, srv, request{method: "POST", path: fmt.Sprintf("/admin/users/%d/disable", invite.ID), cookie: cookie,
		form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("disable invited account: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "POST", path: fmt.Sprintf("/admin/users/%d/enable", invite.ID), cookie: cookie,
		form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("enable invited account: %d %s", w.Code, w.Body)
	}
	invite, err := store.UserByID(invite.ID)
	if err != nil || invite.Status != "invited" {
		t.Fatalf("invited status not restored: %+v %v", invite, err)
	}
}
