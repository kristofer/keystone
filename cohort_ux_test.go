package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

const cohortUXTestRedirect = "http://localhost:3000/callback"

func TestCohortRosterPhase5UX(t *testing.T) {
	srv, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	student := mustUser(t, store, "student@example.com", false)
	invited, err := store.createInvitedUser("invite@example.com", "Invited Person")
	if err != nil {
		t.Fatal(err)
	}
	disabledInvite, err := store.createInvitedUser("disabled-invite@example.com", "Disabled Invite")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`UPDATE users SET status = 'disabled', status_before_disabled = 'invited' WHERE id = ?`, disabledInvite.ID); err != nil {
		t.Fatal(err)
	}
	org, err := store.CreateOrg("school", "School")
	if err != nil {
		t.Fatal(err)
	}
	cohort, err := store.CreateCohort(org.ID, "class", "Class")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetMember(cohort.ID, student.ID, RoleStudent); err != nil {
		t.Fatal(err)
	}
	if err := store.SetMember(cohort.ID, invited.ID, RoleStudent); err != nil {
		t.Fatal(err)
	}
	if err := store.SetMember(cohort.ID, disabledInvite.ID, RoleStudent); err != nil {
		t.Fatal(err)
	}
	portal, _, err := store.createApp(root.ID, "Portal", cohortUXTestRedirect, "https://portal.example", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.changeAppGrant(root.ID, portal.ID, "cohort", fmt.Sprint(cohort.ID), true); err != nil {
		t.Fatal(err)
	}
	cookie, csrf := login(t, srv, store, root.Email)
	path := fmt.Sprintf("/cohorts/%d", cohort.ID)
	page := do(t, srv, request{method: "GET", path: path, cookie: cookie})
	for _, want := range []string{"<table", student.Email, "Import CSV", "Granted apps", "Last sign-in"} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("cohort page missing %q: %d %s", want, page.Code, page.Body)
		}
	}
	if !strings.Contains(page.Body.String(), "1 of 3 accepted their invite") ||
		!strings.Contains(page.Body.String(), "3 haven't connected GitHub") {
		t.Errorf("readiness bar is incorrect: %s", page.Body)
	}
	if page.Code != http.StatusOK {
		t.Fatalf("cohort page: %d %s", page.Code, page.Body)
	}
	if !strings.Contains(page.Body.String(), "I understand removal ends this member's cohort app access") ||
		!strings.Contains(page.Body.String(), "I understand cohort members will lose access to Portal") {
		t.Fatalf("destructive confirmations do not explain lost cohort app access: %s", page.Body)
	}

	rolePath := path + "/members/" + strconv.FormatInt(student.ID, 10) + "/role"
	form := url.Values{"csrf": {csrf}, "role": {RoleInstructor}}
	w := do(t, srv, request{method: "POST", path: rolePath, cookie: cookie, form: form})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("normal role update: %d %s", w.Code, w.Body)
	}
	if role, err := store.MemberRole(cohort.ID, student.ID); err != nil || role != RoleInstructor {
		t.Fatalf("normal role update persisted %q, %v", role, err)
	}
	form.Set("role", RoleStudent)
	w = do(t, srv, request{method: "POST", path: rolePath, cookie: cookie, htmx: true, form: form})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "student") {
		t.Fatalf("HTMX role update: %d %s", w.Code, w.Body)
	}
	form.Set("role", "owner")
	for _, htmx := range []bool{false, true} {
		w = do(t, srv, request{method: "POST", path: rolePath, cookie: cookie, htmx: htmx, form: form})
		if w.Code != http.StatusUnprocessableEntity {
			t.Errorf("invalid role htmx=%v: %d %s", htmx, w.Code, w.Body)
		}
	}
	form.Set("role", RoleInstructor)
	form.Set("csrf", "bad-token")
	w = do(t, srv, request{method: "POST", path: rolePath, cookie: cookie, form: form})
	if w.Code != http.StatusForbidden {
		t.Fatalf("CSRF check: %d %s", w.Code, w.Body)
	}
	form.Set("csrf", csrf)

	bulkPath := path + "/members/bulk"
	bulkRole := url.Values{
		"csrf": {csrf}, "member_id": {fmt.Sprint(student.ID)},
		"action": {"role"}, "role": {RoleInstructor},
	}
	w = do(t, srv, request{method: "POST", path: bulkPath, cookie: cookie, htmx: true, form: bulkRole})
	if w.Code != http.StatusOK {
		t.Fatalf("bulk role update: %d %s", w.Code, w.Body)
	}
	if role, err := store.MemberRole(cohort.ID, student.ID); err != nil || role != RoleInstructor {
		t.Fatalf("bulk role update persisted %q, %v", role, err)
	}
	bulkInvite := url.Values{
		"csrf": {csrf}, "member_id": {fmt.Sprint(invited.ID)}, "action": {"invite"},
	}
	w = do(t, srv, request{method: "POST", path: bulkPath, cookie: cookie, form: bulkInvite})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("bulk invite resend: %d %s", w.Code, w.Body)
	}
	var inviteCount int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM email_outbox WHERE user_id = ? AND template = 'invite'`, invited.ID).Scan(&inviteCount); err != nil || inviteCount == 0 {
		t.Fatalf("bulk invite wasn't queued: %d %v", inviteCount, err)
	}
	bulk := url.Values{"csrf": {csrf}, "member_id": {fmt.Sprint(student.ID)}, "action": {"remove"}}
	w = do(t, srv, request{method: "POST", path: bulkPath, cookie: cookie, form: bulk})
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bulk remove without confirmation: %d %s", w.Code, w.Body)
	}
	bulk.Set("confirm", "on")
	w = do(t, srv, request{method: "POST", path: bulkPath, cookie: cookie, htmx: true, form: bulk})
	if w.Code != http.StatusOK {
		t.Fatalf("confirmed HTMX bulk remove: %d %s", w.Code, w.Body)
	}
	if _, err := store.MemberRole(cohort.ID, student.ID); err == nil {
		t.Fatal("bulk remove left member in cohort")
	}

	suggestions := do(t, srv, request{method: "GET", path: path + "/member-suggestions?email=invite%40example.com", cookie: cookie})
	if suggestions.Code != http.StatusOK || !strings.Contains(suggestions.Body.String(), invited.Email) ||
		strings.Contains(suggestions.Body.String(), `name="name"`) {
		t.Fatalf("existing-member suggestions: %d %s", suggestions.Code, suggestions.Body)
	}
	unknown := do(t, srv, request{method: "GET", path: path + "/member-suggestions?email=new%40example.com", cookie: cookie})
	if unknown.Code != http.StatusOK || !strings.Contains(unknown.Body.String(), `name="name"`) ||
		!strings.Contains(unknown.Body.String(), "required") {
		t.Fatalf("new-member suggestions should reveal name input: %d %s", unknown.Code, unknown.Body)
	}

	app, _, err := store.createApp(root.ID, "Grader", cohortUXTestRedirect, "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	appForm := url.Values{"csrf": {csrf}, "client_id": {app.ID}, "action": {"grant"}}
	w = do(t, srv, request{method: "POST", path: path + "/apps", cookie: cookie, htmx: true, form: appForm})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Grader") {
		t.Fatalf("HTMX app grant: %d %s", w.Code, w.Body)
	}
	var granted int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM app_grants WHERE client_id = ? AND subject_type = 'cohort' AND subject_id = ?`, app.ID, cohort.ID).Scan(&granted); err != nil || granted != 1 {
		t.Fatalf("app grant persistence: %d %v", granted, err)
	}
	appForm.Set("action", "revoke")
	w = do(t, srv, request{method: "POST", path: path + "/apps", cookie: cookie, form: appForm})
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("app revoke without confirmation: %d %s", w.Code, w.Body)
	}
	appForm.Set("confirm", "on")
	w = do(t, srv, request{method: "POST", path: path + "/apps", cookie: cookie, form: appForm})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("confirmed app revoke: %d %s", w.Code, w.Body)
	}

	if _, err := store.db.Exec(`UPDATE cohorts SET archived_at = 1 WHERE id = ?`, cohort.ID); err != nil {
		t.Fatal(err)
	}
	archiveMutation := url.Values{"csrf": {csrf}, "role": {RoleInstructor}}
	w = do(t, srv, request{method: "POST", path: rolePath, cookie: cookie, form: archiveMutation})
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("archived cohort role mutation: %d %s", w.Code, w.Body)
	}
	archivedPage := do(t, srv, request{method: "GET", path: path, cookie: cookie})
	if archivedPage.Code != http.StatusOK || strings.Contains(archivedPage.Body.String(), "Apply to selected") ||
		!strings.Contains(archivedPage.Body.String(), "Archived") || strings.Contains(archivedPage.Body.String(), "Import CSV") {
		t.Fatalf("archived cohort UI: %d %s", archivedPage.Code, archivedPage.Body)
	}
}

func TestCohortRosterPhase5ReadOnlyPermissions(t *testing.T) {
	srv, store, _ := newTestServer(t)
	instructor := mustUser(t, store, "instructor@example.com", false)
	student := mustUser(t, store, "student@example.com", false)
	org, _ := store.CreateOrg("school", "School")
	cohort, _ := store.CreateCohort(org.ID, "class", "Class")
	if err := store.SetMember(cohort.ID, instructor.ID, RoleInstructor); err != nil {
		t.Fatal(err)
	}
	if err := store.SetMember(cohort.ID, student.ID, RoleStudent); err != nil {
		t.Fatal(err)
	}
	cookie, csrf := login(t, srv, store, instructor.Email)
	page := do(t, srv, request{method: "GET", path: fmt.Sprintf("/cohorts/%d", cohort.ID), cookie: cookie})
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), student.Email) ||
		strings.Contains(page.Body.String(), "Apply to selected") || strings.Contains(page.Body.String(), "Import CSV") {
		t.Fatalf("instructor must see a read-only roster: %d %s", page.Code, page.Body)
	}
	w := do(t, srv, request{
		method: "POST", path: fmt.Sprintf("/cohorts/%d/members/%d/role", cohort.ID, student.ID),
		cookie: cookie, form: url.Values{"csrf": {csrf}, "role": {RoleInstructor}},
	})
	if w.Code != http.StatusForbidden {
		t.Fatalf("instructor role mutation: %d %s", w.Code, w.Body)
	}
}
