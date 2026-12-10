package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestOrgManagement(t *testing.T) {
	s, store, _ := newTestServer(t)
	admin := mustUser(t, store, "admin@example.com", true)
	cookie, csrf := login(t, s, store, admin.Email)
	org, err := store.CreateOrg("before", "Before")
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.CreateOrg("taken", "Other")
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/admin/orgs/%d/settings", org.ID)
	m := s
	post := func(name, slug string, htmx bool) *httpResponse {
		w := do(t, m, request{method: "POST", path: path, cookie: cookie, htmx: htmx, form: url.Values{"csrf": {csrf}, "name": {name}, "slug": {slug}}})
		return &httpResponse{w.Code, w.Header().Get("HX-Retarget"), w.Body.String()}
	}
	if w := post(" After ", "after", false); w.code != 303 {
		t.Fatalf("normal update: %+v", w)
	}
	if got, _ := store.OrgByID(org.ID); got.Name != "After" || got.Slug != "after" {
		t.Fatalf("updated org: %+v", got)
	}
	if w := post("Again", "after", true); w.code != 200 || !strings.Contains(w.body, "Again") {
		t.Fatalf("htmx update: %+v", w)
	}
	for _, v := range []struct{ name, slug string }{{"", "after"}, {"Name", "Invalid!"}, {"Name", other.Slug}} {
		for _, htmx := range []bool{false, true} {
			w := post(v.name, v.slug, htmx)
			if w.code != 422 || (htmx && w.target != "#form-error") {
				t.Fatalf("invalid update: %+v", w)
			}
		}
	}
	cohort, err := store.CreateCohort(org.ID, "cohort", "Cohort")
	if err != nil {
		t.Fatal(err)
	}
	if w := post("Locked", "changed", false); w.code != 422 {
		t.Fatalf("locked slug: %+v", w)
	}
	if w := post("Locked", "changed", true); w.code != 422 || w.target != "#form-error" {
		t.Fatalf("locked slug HTMX: %+v", w)
	}
	if w := post("Renamed", "after", true); w.code != 200 {
		t.Fatalf("locked slug unchanged: %+v", w)
	}
	if got, _ := store.OrgByID(org.ID); got.Name != "Renamed" || got.Slug != "after" {
		t.Fatalf("locked org: %+v", got)
	}
	w := do(t, m, request{method: "POST", path: fmt.Sprintf("/admin/cohorts/%d/archive", cohort.ID), cookie: cookie, form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("archive cohort: %d %s", w.Code, w.Body)
	}
	if w := post("Renamed", "changed", true); w.code != 422 {
		t.Fatalf("archived cohort must still lock slug: %+v", w)
	}
	var auditCount int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE actor_user_id = ? AND action = 'org_updated' AND target_type = 'org' AND target_id = ?`,
		admin.ID, fmt.Sprint(org.ID)).Scan(&auditCount); err != nil || auditCount != 3 {
		t.Fatalf("audit count=%d err=%v", auditCount, err)
	}
}

type httpResponse struct {
	code         int
	target, body string
}

func TestCohortManagement(t *testing.T) {
	s, store, _ := newTestServer(t)
	admin := mustUser(t, store, "admin@example.com", true)
	cookie, csrf := login(t, s, store, admin.Email)
	org, err := store.CreateOrg("org", "Org")
	if err != nil {
		t.Fatal(err)
	}
	cohort, err := store.CreateCohort(org.ID, "cohort", "Before")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetMember(cohort.ID, admin.ID, RoleInstructor); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/admin/cohorts/%d/", cohort.ID)
	m := s
	post := func(action, name string, htmx bool) *httpResponse {
		w := do(t, m, request{method: "POST", path: base + action, cookie: cookie, htmx: htmx, form: url.Values{"csrf": {csrf}, "name": {name}}})
		return &httpResponse{w.Code, w.Header().Get("HX-Retarget"), w.Body.String()}
	}
	if w := post("settings", "After", false); w.code != 303 {
		t.Fatalf("normal rename: %+v", w)
	}
	if w := post("settings", "Again", true); w.code != 200 || !strings.Contains(w.body, "Again") {
		t.Fatalf("htmx rename: %+v", w)
	}
	for _, htmx := range []bool{false, true} {
		if w := post("settings", "", htmx); w.code != 422 || (htmx && w.target != "#form-error") {
			t.Fatalf("invalid name: %+v", w)
		}
	}
	if w := post("archive", "", false); w.code != 303 {
		t.Fatalf("archive: %+v", w)
	}
	var archived any
	if err := store.db.QueryRow("SELECT archived_at FROM cohorts WHERE id = ?", cohort.ID).Scan(&archived); err != nil || archived == nil {
		t.Fatalf("archived=%v err=%v", archived, err)
	}
	listed, err := store.ListCohorts(org.ID)
	if err != nil || len(listed) != 0 {
		t.Fatalf("archived cohort in default list: %+v, %v", listed, err)
	}
	memberships, err := store.Memberships(admin.ID)
	if err != nil || len(memberships) != 1 || memberships[0].ID != cohort.ID {
		t.Fatalf("archiving removed membership: %+v, %v", memberships, err)
	}
	if w := post("unarchive", "", true); w.code != 200 || !strings.Contains(w.body, "Archive") {
		t.Fatalf("unarchive: %+v", w)
	}
	if err := store.db.QueryRow("SELECT archived_at FROM cohorts WHERE id = ?", cohort.ID).Scan(&archived); err != nil || archived != nil {
		t.Fatalf("archived=%v err=%v", archived, err)
	}
	listed, err = store.ListCohorts(org.ID)
	if err != nil || len(listed) != 1 || listed[0].ID != cohort.ID {
		t.Fatalf("unarchived cohort absent from default list: %+v, %v", listed, err)
	}
	if got, _ := store.CohortByID(cohort.ID); got.Name != "Again" || got.Slug != "cohort" {
		t.Fatalf("cohort: %+v", got)
	}
	if w := post("archive", "", true); w.code != 200 || !strings.Contains(w.body, "Unarchive") {
		t.Fatalf("htmx archive: %+v", w)
	}
	orgPage := do(t, m, request{method: "GET", path: fmt.Sprintf("/admin/orgs/%d/settings", org.ID), cookie: cookie})
	if orgPage.Code != 200 || !strings.Contains(orgPage.Body.String(), "Again") {
		t.Fatalf("archived cohort inaccessible: %d %s", orgPage.Code, orgPage.Body)
	}
	if w := post("unarchive", "", false); w.code != 303 {
		t.Fatalf("normal unarchive: %+v", w)
	}
	var auditCount int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE actor_user_id = ? AND target_type = 'cohort' AND target_id = ?`,
		admin.ID, fmt.Sprint(cohort.ID)).Scan(&auditCount); err != nil || auditCount != 6 {
		t.Fatalf("audit count=%d err=%v", auditCount, err)
	}
}

func TestManagementAuthorizationAndAuditRollback(t *testing.T) {
	s, store, _ := newTestServer(t)
	admin := mustUser(t, store, "admin@example.com", true)
	student := mustUser(t, store, "student@example.com", false)
	adminCookie, csrf := login(t, s, store, admin.Email)
	studentCookie, studentCSRF := login(t, s, store, student.Email)
	org, err := store.CreateOrg("org", "Original")
	if err != nil {
		t.Fatal(err)
	}
	cohort, err := store.CreateCohort(org.ID, "cohort", "Original")
	if err != nil {
		t.Fatal(err)
	}
	m := s
	path := fmt.Sprintf("/admin/cohorts/%d/archive", cohort.ID)
	for _, rq := range []request{
		{method: "POST", path: path, cookie: adminCookie},
		{method: "POST", path: path, cookie: studentCookie, form: url.Values{"csrf": {studentCSRF}}},
	} {
		if w := do(t, m, rq); w.Code != http.StatusForbidden {
			t.Fatalf("unauthorized mutation: %d %s", w.Code, w.Body)
		}
	}
	if _, err := store.db.Exec(`DROP TABLE audit_log`); err != nil {
		t.Fatal(err)
	}
	w := do(t, m, request{method: "POST", path: path, cookie: adminCookie, form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("missing audit table: %d %s", w.Code, w.Body)
	}
	var archived any
	if err := store.db.QueryRow("SELECT archived_at FROM cohorts WHERE id = ?", cohort.ID).Scan(&archived); err != nil || archived != nil {
		t.Fatalf("failed audit did not roll back: archived=%v err=%v", archived, err)
	}
}
