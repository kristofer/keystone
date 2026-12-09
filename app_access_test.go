package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestAppAccessManagement(t *testing.T) {
	srv, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	person := mustUser(t, store, "person@example.com", false)
	other := mustUser(t, store, "other@example.com", false)
	mustConnectTestGitHub(t, store, root, person, other)
	cookie, csrf := login(t, srv, store, root.Email)
	memberCookie, memberCSRF := login(t, srv, store, person.Email)
	app, _, err := store.CreateClient("Portal", testRedirect, false)
	if err != nil {
		t.Fatal(err)
	}
	org, err := store.CreateOrg("school", "School")
	if err != nil {
		t.Fatal(err)
	}
	cohort, err := store.CreateCohort(org.ID, "java", "Java")
	if err != nil {
		t.Fatal(err)
	}
	if err = store.SetMember(cohort.ID, person.ID, RoleStudent); err != nil {
		t.Fatal(err)
	}
	base := "/admin/clients/" + app.ID + "/access"
	page := do(t, srv, request{method: "GET", path: base, cookie: cookie})
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Check a person") {
		t.Fatalf("access page: %d %s", page.Code, page.Body)
	}
	apps := do(t, srv, request{method: "GET", path: "/admin/clients", cookie: cookie})
	if !strings.Contains(apps.Body.String(), base) {
		t.Fatal("app list missing access link")
	}
	for _, path := range []string{base, base + "/grants", base + "/revoke", base + "/check"} {
		method := "POST"
		if path == base {
			method = "GET"
		}
		w := do(t, srv, request{method: method, path: path, cookie: memberCookie, form: url.Values{"csrf": {memberCSRF}}})
		if w.Code != http.StatusForbidden {
			t.Errorf("non-admin %s: %d", path, w.Code)
		}
	}
	form := url.Values{"csrf": {csrf}, "subject_type": {"cohort"}, "subject_id": {fmt.Sprint(cohort.ID)}}
	w := do(t, srv, request{method: "POST", path: base + "/grants", cookie: cookie, form: form})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != base {
		t.Fatalf("grant: %d %s", w.Code, w.Body)
	}
	page = do(t, srv, request{method: "GET", path: base, cookie: cookie})
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Java") || !strings.Contains(page.Body.String(), "2 can sign in") {
		t.Fatalf("cohort grant and count: %d %s", page.Code, page.Body)
	}
	check := url.Values{"csrf": {csrf}, "email": {person.Email}}
	w = do(t, srv, request{method: "POST", path: base + "/check", cookie: cookie, form: check, htmx: true})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Yes") || !strings.Contains(w.Body.String(), "Java") || strings.Contains(w.Body.String(), "<!doctype") {
		t.Fatalf("check via cohort: %d %s", w.Code, w.Body)
	}
	form.Set("subject_type", "user")
	form.Set("subject_id", fmt.Sprint(other.ID))
	w = do(t, srv, request{method: "POST", path: base + "/grants", cookie: cookie, form: form, htmx: true})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "3 can sign in") || strings.Contains(w.Body.String(), "<!doctype") {
		t.Fatalf("direct grant: %d %s", w.Code, w.Body)
	}
	for _, htmx := range []bool{false, true} {
		w = do(t, srv, request{method: "POST", path: base + "/grants", cookie: cookie, form: form, htmx: htmx})
		if w.Code != http.StatusUnprocessableEntity || htmx && w.Header().Get("HX-Retarget") != "#form-error" {
			t.Errorf("duplicate htmx=%v: %d %s", htmx, w.Code, w.Body)
		}
	}
	w = do(t, srv, request{method: "POST", path: base + "/revoke", cookie: cookie, form: form, htmx: true})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "2 can sign in") {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	check.Set("email", other.Email)
	w = do(t, srv, request{method: "POST", path: base + "/check", cookie: cookie, form: check})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "No") {
		t.Fatalf("check denied: %d %s", w.Code, w.Body)
	}
	for _, htmx := range []bool{false, true} {
		for _, invalidForm := range []url.Values{
			{"csrf": {csrf}, "subject_type": {"org"}, "subject_id": {"1"}},
			{"csrf": {csrf}, "subject_type": {"user"}, "subject_id": {"999999"}},
			{"csrf": {csrf}, "subject_type": {"cohort"}, "subject_id": {"not-an-id"}},
		} {
			w = do(t, srv, request{method: "POST", path: base + "/grants", cookie: cookie, form: invalidForm, htmx: htmx})
			if w.Code != http.StatusUnprocessableEntity {
				t.Errorf("invalid grant %v htmx=%v: %d %s", invalidForm, htmx, w.Code, w.Body)
			}
		}
		check.Set("email", "missing@example.com")
		w = do(t, srv, request{method: "POST", path: base + "/check", cookie: cookie, form: check, htmx: htmx})
		if w.Code != http.StatusUnprocessableEntity {
			t.Errorf("unknown person htmx=%v: %d %s", htmx, w.Code, w.Body)
		}
	}
	form.Set("csrf", "wrong")
	w = do(t, srv, request{method: "POST", path: base + "/revoke", cookie: cookie, form: form})
	if w.Code != http.StatusForbidden {
		t.Errorf("missing CSRF: %d", w.Code)
	}
	events, err := store.ListAuditEvents(100)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, e := range events {
		if e.TargetType == "client" && e.TargetID == app.ID {
			counts[e.Action]++
		}
	}
	if counts["app_access_granted"] != 2 || counts["app_access_revoked"] != 1 {
		t.Errorf("audit: %v", counts)
	}
}

func TestAppAccessAuditRollback(t *testing.T) {
	srv, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	person := mustUser(t, store, "person@example.com", false)
	cookie, csrf := login(t, srv, store, root.Email)
	app, _, err := store.CreateClient("Portal", testRedirect, false)
	if err != nil {
		t.Fatal(err)
	}
	base := "/admin/clients/" + app.ID + "/access"
	form := url.Values{"csrf": {csrf}, "subject_type": {"user"}, "subject_id": {fmt.Sprint(person.ID)}}
	if _, err := store.db.Exec(`CREATE TRIGGER fail_grant_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(FAIL, 'audit failed'); END`); err != nil {
		t.Fatal(err)
	}
	w := do(t, srv, request{method: "POST", path: base + "/grants", cookie: cookie, form: form})
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("audit failure: %d %s", w.Code, w.Body)
	}
	var n int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM app_grants WHERE client_id = ?`, app.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("grant not rolled back: %d %v", n, err)
	}
	if _, err := store.db.Exec(`DROP TRIGGER fail_grant_audit`); err != nil {
		t.Fatal(err)
	}
	w = do(t, srv, request{method: "POST", path: base + "/grants", cookie: cookie, form: form})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("grant: %d %s", w.Code, w.Body)
	}
	if _, err := store.db.Exec(`CREATE TRIGGER fail_revoke_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(FAIL, 'audit failed'); END`); err != nil {
		t.Fatal(err)
	}
	w = do(t, srv, request{method: "POST", path: base + "/revoke", cookie: cookie, form: form})
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("revoke audit failure: %d %s", w.Code, w.Body)
	}
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM app_grants WHERE client_id = ?`, app.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("revoke not rolled back: %d %v", n, err)
	}
}

func TestAppAccessLiveEligibility(t *testing.T) {
	srv, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	person := mustUser(t, store, "person@example.com", false)
	invited := mustUser(t, store, "invited@example.com", false)
	mustConnectTestGitHub(t, store, root, person, invited)
	cookie, csrf := login(t, srv, store, root.Email)
	app, _, err := store.CreateClient("Portal", testRedirect, false)
	if err != nil {
		t.Fatal(err)
	}
	org, err := store.CreateOrg("school", "School")
	if err != nil {
		t.Fatal(err)
	}
	cohort, err := store.CreateCohort(org.ID, "java", "Java")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{person.ID, invited.ID} {
		if err := store.SetMember(cohort.ID, id, RoleStudent); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.db.Exec(`UPDATE users SET status = 'invited' WHERE id = ?`, invited.ID); err != nil {
		t.Fatal(err)
	}
	base := "/admin/clients/" + app.ID + "/access"
	form := url.Values{"csrf": {csrf}, "subject_type": {"cohort"}, "subject_id": {fmt.Sprint(cohort.ID)}}
	w := do(t, srv, request{method: "POST", path: base + "/grants", cookie: cookie, form: form})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("grant: %d %s", w.Code, w.Body)
	}
	form.Set("subject_type", "user")
	form.Set("subject_id", fmt.Sprint(person.ID))
	w = do(t, srv, request{method: "POST", path: base + "/grants", cookie: cookie, form: form})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("direct grant: %d %s", w.Code, w.Body)
	}
	checkCount := func(want string) {
		t.Helper()
		page := do(t, srv, request{method: "GET", path: base, cookie: cookie})
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), want+" can sign in") {
			t.Fatalf("count %s: %d %s", want, page.Code, page.Body)
		}
	}
	checkPerson := func(email, want string) {
		t.Helper()
		w := do(t, srv, request{method: "POST", path: base + "/check", cookie: cookie,
			form: url.Values{"csrf": {csrf}, "email": {email}}})
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("check %s: %d %s", email, w.Code, w.Body)
		}
	}
	checkCount("2") // root and person; duplicate grants are not double-counted.
	checkPerson(invited.Email, "No:")
	if _, err := store.db.Exec(`UPDATE users SET status = 'disabled' WHERE id = ?`, person.ID); err != nil {
		t.Fatal(err)
	}
	checkCount("1")
	checkPerson(person.Email, "No:")
	if _, err := store.db.Exec(`UPDATE users SET status = 'active' WHERE id = ?`, person.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`UPDATE cohorts SET archived_at = 1 WHERE id = ?`, cohort.ID); err != nil {
		t.Fatal(err)
	}
	form.Set("subject_type", "user")
	form.Set("subject_id", fmt.Sprint(person.ID))
	w = do(t, srv, request{method: "POST", path: base + "/revoke", cookie: cookie, form: form})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("revoke direct grant: %d %s", w.Code, w.Body)
	}
	checkCount("2")
	checkPerson(person.Email, "Java")
	if err := store.RemoveMember(cohort.ID, person.ID); err != nil {
		t.Fatal(err)
	}
	checkCount("1")
	checkPerson(person.Email, "No:")
	if _, err := store.db.Exec(`UPDATE clients SET disabled_at = 1 WHERE id = ?`, app.ID); err != nil {
		t.Fatal(err)
	}
	checkCount("0")
	checkPerson(root.Email, "No:")
}
