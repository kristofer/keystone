package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestOrgAdminManagementAndClaims(t *testing.T) {
	_, store, _ := newTestServer(t)
	actor := mustUser(t, store, "super@example.com", true)
	person := mustUser(t, store, "lead@example.com", false)
	org, err := store.CreateOrg("school", "School")
	if err != nil {
		t.Fatal(err)
	}

	if err := store.SetOrgAdminWithAudit(actor.ID, org.ID, person.ID); err != nil {
		t.Fatal(err)
	}
	claims, err := store.OrgAdminClaims(person.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(claims) != 1 || claims[0].Org != org.Slug || claims[0].Name != org.Name || claims[0].Role != RoleInstructor {
		t.Fatalf("org claims: %+v", claims)
	}
	var auditCount int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM audit_log
		WHERE actor_user_id = ? AND action = 'org_admin_added' AND target_type = 'org_admin' AND target_id = ?`,
		actor.ID, fmt.Sprintf("%d:%d", org.ID, person.ID)).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("add audit count=%d err=%v", auditCount, err)
	}

	if err := store.SetOrgAdminWithAudit(actor.ID, org.ID, person.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveOrgAdminWithAudit(actor.ID, org.ID, person.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveOrgAdminWithAudit(actor.ID, org.ID, person.ID); err == nil {
		t.Fatal("removing a nonexistent org admin succeeded")
	}
	claims, err = store.OrgAdminClaims(person.ID)
	if err != nil || len(claims) != 0 {
		t.Fatalf("removed org claims: %+v, %v", claims, err)
	}
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM audit_log
		WHERE actor_user_id = ? AND action = 'org_admin_removed' AND target_type = 'org_admin' AND target_id = ?`,
		actor.ID, fmt.Sprintf("%d:%d", org.ID, person.ID)).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("remove audit count=%d err=%v", auditCount, err)
	}
}

func TestOrgAdminAuditFailuresRollBack(t *testing.T) {
	_, store, _ := newTestServer(t)
	actor := mustUser(t, store, "super@example.com", true)
	first := mustUser(t, store, "first@example.com", false)
	second := mustUser(t, store, "second@example.com", false)
	org, err := store.CreateOrg("school", "School")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO org_admins (org_id, user_id) VALUES (?, ?)`, org.ID, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`DROP TABLE audit_log`); err != nil {
		t.Fatal(err)
	}
	if err := store.SetOrgAdminWithAudit(actor.ID, org.ID, second.ID); err == nil {
		t.Fatal("expected add to fail without audit table")
	}
	if err := store.RemoveOrgAdminWithAudit(actor.ID, org.ID, first.ID); err == nil {
		t.Fatal("expected remove to fail without audit table")
	}
	var count int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM org_admins WHERE org_id = ?`, org.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("audit failure changed membership count=%d err=%v", count, err)
	}
}

func TestOrgAdminManagementPagesAndProtectedMutations(t *testing.T) {
	s, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	person := mustUser(t, store, "lead@example.com", false)
	student := mustUser(t, store, "student@example.com", false)
	rootCookie, csrf := login(t, s, store, root.Email)
	studentCookie, studentCSRF := login(t, s, store, student.Email)
	org, err := store.CreateOrg("school", "School")
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/orgs/{id}/settings", s.requireSuperAdmin(s.handleOrgSettings))
	mux.HandleFunc("GET /admin/orgs/{id}", s.requireSuperAdmin(s.handleOrg))
	mux.HandleFunc("POST /admin/orgs/{id}/admins", s.requireSuperAdmin(s.handleAddOrgAdmin))
	mux.HandleFunc("POST /admin/orgs/{id}/admins/{uid}/remove", s.requireSuperAdmin(s.handleRemoveOrgAdmin))
	mux.HandleFunc("GET /admin/users/{id}", s.requireSuperAdmin(s.handleUser))
	mux.HandleFunc("POST /admin/users/{id}/github/disconnect", s.requireSuperAdmin(s.handleGitHubDisconnect))
	mux.HandleFunc("POST /admin/users/{id}/orgs", s.requireSuperAdmin(s.handleAddUserOrgAdmin))
	mux.HandleFunc("POST /admin/users/{id}/orgs/{orgID}/remove", s.requireSuperAdmin(s.handleRemoveUserOrgAdmin))

	orgPath := fmt.Sprintf("/admin/orgs/%d/settings", org.ID)
	page := do(t, mux, request{method: "GET", path: orgPath, cookie: rootCookie})
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Organization administrators") ||
		!strings.Contains(page.Body.String(), "Add administrator") {
		t.Fatalf("org admin controls: %d %s", page.Code, page.Body)
	}
	orgPagePath := fmt.Sprintf("/admin/orgs/%d", org.ID)
	page = do(t, mux, request{method: "GET", path: orgPagePath, cookie: rootCookie})
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Organization administrators") ||
		!strings.Contains(page.Body.String(), "Add administrator") {
		t.Fatalf("org detail admin controls: %d %s", page.Code, page.Body)
	}
	personPath := fmt.Sprintf("/admin/users/%d", person.ID)
	if _, err := store.db.Exec(`UPDATE users SET github = 'lead-handle', github_id = 2345 WHERE id = ?`, person.ID); err != nil {
		t.Fatal(err)
	}
	page = do(t, mux, request{method: "GET", path: personPath, cookie: rootCookie})
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Organization administrator of") {
		t.Fatalf("person org admin controls: %d %s", page.Code, page.Body)
	}
	if !strings.Contains(page.Body.String(), "/github/disconnect") || !strings.Contains(page.Body.String(), "lead-handle") {
		t.Fatalf("person GitHub disconnect control: %d %s", page.Code, page.Body)
	}

	addOrgPath := fmt.Sprintf("/admin/orgs/%d/admins", org.ID)
	addForm := url.Values{"csrf": {csrf}, "email": {person.Email}}
	if w := do(t, mux, request{method: "POST", path: addOrgPath, cookie: rootCookie, form: addForm}); w.Code != http.StatusSeeOther {
		t.Fatalf("org-page add: %d %s", w.Code, w.Body)
	}
	page = do(t, mux, request{method: "GET", path: orgPath, cookie: rootCookie})
	if !strings.Contains(page.Body.String(), person.Email) {
		t.Fatalf("org page did not show admin: %s", page.Body)
	}
	page = do(t, mux, request{method: "GET", path: orgPagePath, cookie: rootCookie})
	if !strings.Contains(page.Body.String(), person.Email) {
		t.Fatalf("org detail did not show admin: %s", page.Body)
	}
	page = do(t, mux, request{method: "GET", path: personPath, cookie: rootCookie})
	if !strings.Contains(page.Body.String(), org.Name) {
		t.Fatalf("person page did not show org admin role: %s", page.Body)
	}
	if w := do(t, mux, request{method: "POST", path: fmt.Sprintf("/admin/orgs/%d/admins/%d/remove", org.ID, person.ID),
		cookie: rootCookie, htmx: true, form: url.Values{"csrf": {csrf}, "return_to": {"org"}}}); w.Code != http.StatusOK ||
		strings.Contains(w.Body.String(), person.Email) {
		t.Fatalf("org-page HTMX remove: %d %s", w.Code, w.Body)
	}
	if w := do(t, mux, request{method: "POST", path: addOrgPath, cookie: rootCookie,
		form: url.Values{"csrf": {csrf}, "email": {person.Email}, "return_to": {"org"}}}); w.Code != http.StatusSeeOther ||
		w.Header().Get("Location") != orgPagePath {
		t.Fatalf("org-page add: %d location=%q %s", w.Code, w.Header().Get("Location"), w.Body)
	}

	invalid := do(t, mux, request{method: "POST", path: addOrgPath, cookie: rootCookie, htmx: true,
		form: url.Values{"csrf": {csrf}, "email": {"missing@example.com"}}})
	if invalid.Code != http.StatusUnprocessableEntity || invalid.Header().Get("HX-Retarget") != "#form-error" {
		t.Fatalf("invalid org admin: %d %+v %s", invalid.Code, invalid.Header(), invalid.Body)
	}
	if denied := do(t, mux, request{method: "POST", path: addOrgPath, cookie: studentCookie,
		form: url.Values{"csrf": {studentCSRF}, "email": {person.Email}}}); denied.Code != http.StatusForbidden {
		t.Fatalf("non-super-admin mutation: %d %s", denied.Code, denied.Body)
	}
	if denied := do(t, mux, request{method: "POST", path: addOrgPath, cookie: rootCookie,
		form: url.Values{"email": {person.Email}}}); denied.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF mutation: %d %s", denied.Code, denied.Body)
	}

	personAddPath := fmt.Sprintf("/admin/users/%d/orgs", person.ID)
	if w := do(t, mux, request{method: "POST", path: personAddPath, cookie: rootCookie, htmx: true,
		form: url.Values{"csrf": {csrf}, "org_id": {fmt.Sprint(org.ID)}}}); w.Code != http.StatusOK {
		t.Fatalf("person-page duplicate add: %d %s", w.Code, w.Body)
	}
	removePath := fmt.Sprintf("/admin/users/%d/orgs/%d/remove", person.ID, org.ID)
	if w := do(t, mux, request{method: "POST", path: removePath, cookie: rootCookie,
		form: url.Values{"csrf": {csrf}}}); w.Code != http.StatusSeeOther {
		t.Fatalf("person-page remove: %d %s", w.Code, w.Body)
	}
	if w := do(t, mux, request{method: "POST", path: fmt.Sprintf("/admin/orgs/%d/admins/%d/remove", org.ID, person.ID),
		cookie: rootCookie, form: url.Values{"csrf": {csrf}}}); w.Code != http.StatusNotFound {
		t.Fatalf("org-page stale remove: %d %s", w.Code, w.Body)
	}
	if w := do(t, mux, request{method: "POST", path: personPath + "/github/disconnect", cookie: rootCookie,
		form: url.Values{"csrf": {csrf}}}); w.Code != http.StatusSeeOther {
		t.Fatalf("disconnect GitHub: %d %s", w.Code, w.Body)
	}
	page = do(t, mux, request{method: "GET", path: personPath, cookie: rootCookie})
	if strings.Contains(page.Body.String(), "/github/disconnect") || !strings.Contains(page.Body.String(), "GitHub: not connected") {
		t.Fatalf("disconnected GitHub still shown: %d %s", page.Code, page.Body)
	}

	// Both path IDs must resolve to the requested association; an arbitrary
	// target user or organization must never be affected by a crafted request.
	if w := do(t, mux, request{method: "POST", path: fmt.Sprintf("/admin/users/%d/orgs/%d/remove", student.ID, org.ID),
		cookie: rootCookie, form: url.Values{"csrf": {csrf}}}); w.Code != http.StatusNotFound {
		t.Fatalf("cross-user remove: %d %s", w.Code, w.Body)
	}
}
