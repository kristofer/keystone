package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAdminSetUserPassword(t *testing.T) {
	srv, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	target, err := store.createInvitedUser("invite@example.com", "Invite")
	if err != nil {
		t.Fatal(err)
	}
	other := mustUser(t, store, "other@example.com", false)
	cookie, csrf := login(t, srv, store, root.Email)
	otherCookie, otherCSRF := login(t, srv, store, other.Email)
	path := fmt.Sprintf("/admin/users/%d/password", target.ID)
	page := do(t, srv, request{method: "GET", path: fmt.Sprintf("/admin/users/%d", target.ID), cookie: cookie})
	if !strings.Contains(page.Body.String(), path) {
		t.Fatalf("invited user lacks password form: %d %s", page.Code, page.Body)
	}
	form := url.Values{"csrf": {csrf}, "password": {"short"}, "confirm_password": {"short"}}
	for _, htmx := range []bool{false, true} {
		w := do(t, srv, request{method: "POST", path: path, cookie: cookie, htmx: htmx, form: form})
		if w.Code != http.StatusUnprocessableEntity || (htmx && w.Header().Get("HX-Retarget") != "#form-error") {
			t.Fatalf("short password htmx=%v: %d %s", htmx, w.Code, w.Body)
		}
	}
	form.Set("password", "chosen-passphrase-123")
	form.Set("confirm_password", "mismatch")
	if w := do(t, srv, request{method: "POST", path: path, cookie: cookie, form: form}); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched passwords: %d %s", w.Code, w.Body)
	}
	form.Set("confirm_password", "chosen-passphrase-123")
	if w := do(t, srv, request{method: "POST", path: path, cookie: otherCookie, form: url.Values{"csrf": {otherCSRF}, "password": {"new-password"}, "confirm_password": {"new-password"}}}); w.Code != http.StatusForbidden {
		t.Fatalf("non-super-admin: %d", w.Code)
	}
	if w := do(t, srv, request{method: "POST", path: path, cookie: cookie, form: url.Values{"password": {"new-password"}}}); w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF: %d", w.Code)
	}
	if w := do(t, srv, request{method: "POST", path: path, cookie: cookie, form: form}); w.Code != http.StatusSeeOther {
		t.Fatalf("set password: %d %s", w.Code, w.Body)
	}
	target, err = store.UserByID(target.ID)
	if err != nil || target.Status != "active" || !target.ForcePasswordChange || !checkPassword(target.PasswordHash, "chosen-passphrase-123") || target.EmailVerifiedAt != nil {
		t.Fatalf("updated user: %+v %v", target, err)
	}
	targetCookie := do(t, srv, request{method: "POST", path: "/login", form: url.Values{"email": {target.Email}, "password": {"chosen-passphrase-123"}}}).Result().Cookies()[0].Value
	client, _, err := store.CreateClient("Client", "https://app.example/callback", true)
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.IssueToken(Token{Kind: "access", ClientID: client.ID, UserID: target.ID, ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	w := do(t, srv, request{method: "POST", path: path, cookie: cookie, htmx: true, form: form})
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "chosen-passphrase-123") {
		t.Fatalf("HTMX password update: %d %s", w.Code, w.Body)
	}
	if _, err := store.SessionByToken(targetCookie); err != ErrNotFound {
		t.Fatalf("session not revoked: %v", err)
	}
	if _, err := store.LookupToken(token, "access"); err != ErrNotFound {
		t.Fatalf("token not revoked: %v", err)
	}
	if err := store.setUserDisabled(root.ID, target.ID, true); err != nil {
		t.Fatal(err)
	}
	if w := do(t, srv, request{method: "POST", path: path, cookie: cookie, htmx: true, form: form}); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("disabled user: %d %s", w.Code, w.Body)
	}
}

func TestAdminVerifyUserEmail(t *testing.T) {
	srv, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	admin := mustUser(t, store, "admin@example.com", false)
	orgAdmin := mustUser(t, store, "orgadmin@example.com", false)
	student := mustUser(t, store, "student@example.com", false)
	invite, err := store.createInvitedUser("invite@example.com", "Invite")
	if err != nil {
		t.Fatal(err)
	}
	outsider := mustUser(t, store, "outsider@example.com", false)
	org, _ := store.CreateOrg("school", "School")
	cohort, _ := store.CreateCohort(org.ID, "class", "Class")
	for _, m := range []struct {
		u    User
		role string
	}{{admin, RoleInstructor}, {student, RoleStudent}, {invite, RoleStudent}} {
		if err := store.SetMember(cohort.ID, m.u.ID, m.role); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.SetOrgAdminWithAudit(root.ID, org.ID, orgAdmin.ID); err != nil {
		t.Fatal(err)
	}
	rootCookie, rootCSRF := login(t, srv, store, root.Email)
	adminCookie, adminCSRF := login(t, srv, store, admin.Email)
	orgCookie, orgCSRF := login(t, srv, store, orgAdmin.Email)
	studentCookie, studentCSRF := login(t, srv, store, student.Email)
	base := fmt.Sprintf("/cohorts/%d", cohort.ID)
	path := fmt.Sprintf("%s/members/%d/verify-email", base, invite.ID)
	page := do(t, srv, request{method: "GET", path: base, cookie: adminCookie})
	if !strings.Contains(page.Body.String(), path) {
		t.Fatalf("admin roster missing verify action: %d %s", page.Code, page.Body)
	}
	form := url.Values{"csrf": {adminCSRF}, "email": {invite.Email}}
	if w := do(t, srv, request{method: "POST", path: path, cookie: studentCookie, form: url.Values{"csrf": {studentCSRF}, "email": {invite.Email}}}); w.Code != http.StatusForbidden {
		t.Fatalf("student verification: %d", w.Code)
	}
	if w := do(t, srv, request{method: "POST", path: path, cookie: adminCookie, form: url.Values{"email": {invite.Email}}}); w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF: %d", w.Code)
	}
	if w := do(t, srv, request{method: "POST", path: fmt.Sprintf("%s/members/%d/verify-email", base, outsider.ID), cookie: adminCookie, form: form}); w.Code != http.StatusNotFound {
		t.Fatalf("outside member: %d %s", w.Code, w.Body)
	}
	form.Set("email", "stale@example.com")
	for _, htmx := range []bool{false, true} {
		w := do(t, srv, request{method: "POST", path: path, cookie: adminCookie, htmx: htmx, form: form})
		if w.Code != http.StatusUnprocessableEntity || (htmx && w.Header().Get("HX-Retarget") != "#form-error") {
			t.Fatalf("stale email htmx=%v: %d %s", htmx, w.Code, w.Body)
		}
	}
	form.Set("email", invite.Email)
	if w := do(t, srv, request{method: "POST", path: path, cookie: adminCookie, form: form}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != base {
		t.Fatalf("admin verification: %d %s", w.Code, w.Body)
	}
	invite, err = store.UserByID(invite.ID)
	if err != nil || invite.EmailVerifiedAt == nil || invite.Status != "invited" {
		t.Fatalf("verified invite: %+v %v", invite, err)
	}
	claims, err := srv.userClaims(invite, "openid email")
	if err != nil || claims["email_verified"] != true {
		t.Fatalf("verified email claim: %v %v", claims, err)
	}
	orgPath := fmt.Sprintf("%s/members/%d/verify-email", base, student.ID)
	if w := do(t, srv, request{method: "POST", path: orgPath, cookie: orgCookie, htmx: true, form: url.Values{"csrf": {orgCSRF}, "email": {student.Email}}}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Verified") {
		t.Fatalf("org admin HTMX verification: %d %s", w.Code, w.Body)
	}
	superPath := fmt.Sprintf("/admin/users/%d/verify-email", outsider.ID)
	if w := do(t, srv, request{method: "POST", path: superPath, cookie: rootCookie, form: url.Values{"csrf": {rootCSRF}, "email": {outsider.Email}}}); w.Code != http.StatusSeeOther {
		t.Fatalf("super admin verification: %d %s", w.Code, w.Body)
	}
	var audits int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'user_email_verified'`).Scan(&audits); err != nil || audits != 3 {
		t.Fatalf("verification audits: %d %v", audits, err)
	}
	if _, err := store.db.Exec(`UPDATE cohorts SET archived_at = ? WHERE id = ?`, time.Now().Unix(), cohort.ID); err != nil {
		t.Fatal(err)
	}
	if w := do(t, srv, request{method: "POST", path: path, cookie: adminCookie, htmx: true, form: form}); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("archived cohort verification: %d %s", w.Code, w.Body)
	}
	if w := do(t, srv, request{method: "GET", path: base, cookie: adminCookie}); strings.Contains(w.Body.String(), "Mark email verified") {
		t.Fatalf("archived roster offers verification: %s", w.Body)
	}
	if err := store.updateManagedUser(root.ID, invite.ID, "changed@example.com", invite.Name); err != nil {
		t.Fatal(err)
	}
	invite, err = store.UserByID(invite.ID)
	if err != nil || invite.EmailVerifiedAt != nil {
		t.Fatalf("email change did not clear verification: %+v %v", invite, err)
	}
}
