package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestPeopleListSearchFiltersAndRendering(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "admin@example.com", true)
	person := mustUser(t, store, "ada@example.com", false)
	other := mustUser(t, store, "sam@example.com", false)
	if _, err := store.db.Exec(`UPDATE users SET github = 'ada-code', github_id = 42 WHERE id = ?`, person.ID); err != nil {
		t.Fatal(err)
	}
	org, err := store.CreateOrg("makers", "Makers")
	if err != nil {
		t.Fatal(err)
	}
	cohort, err := store.CreateCohort(org.ID, "spring", "Spring cohort")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetMember(cohort.ID, person.ID, RoleStudent); err != nil {
		t.Fatal(err)
	}
	if err := store.SetOrgAdminWithAudit(admin.ID, org.ID, other.ID); err != nil {
		t.Fatal(err)
	}
	app, _, err := store.CreateClient("Course app", "https://app.example/callback", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id) VALUES (?, 'user', ?)`, app.ID, person.ID); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name  string
		query string
		want  int
	}{
		{"GitHub search", "q=ada-code", 1},
		{"email search", "q=ADA%40example.com", 1},
		{"organization filter", "org=" + strconv.FormatInt(org.ID, 10), 2},
		{"cohort filter", "cohort=" + strconv.FormatInt(cohort.ID, 10), 1},
		// Ada by her grant, and the super admin, who needs no grant or GitHub.
		{"app access filter", "app=" + app.ID + "&app_access=has", 2},
		{"invalid values are ignored", "status=unexpected&sort=invalid&direction=invalid", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/admin/users?"+tc.query, nil)
			data, err := store.peoplePageData(r)
			if err != nil {
				t.Fatal(err)
			}
			if data.Total != tc.want {
				t.Fatalf("people count = %d, want %d", data.Total, tc.want)
			}
			if tc.name == "invalid values are ignored" && (data.Query.Sort != "name" || data.Query.Direction != "asc") {
				t.Fatalf("invalid sort values were not normalized: %+v", data.Query)
			}
		})
	}

	cookie, _ := login(t, srv, store, admin.Email)
	actor, err := store.UserByID(admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	session, err := store.SessionByToken(cookie)
	if err != nil {
		t.Fatal(err)
	}
	normal := httptest.NewRecorder()
	srv.showPeople(normal, httptest.NewRequest(http.MethodGet, "/admin/users?q=ada-code", nil), http.StatusOK, actor, session, "")
	if normal.Code != http.StatusOK || !strings.Contains(normal.Body.String(), "ada@example.com") || !strings.Contains(normal.Body.String(), "1 people") {
		t.Fatalf("normal People list: %d %s", normal.Code, normal.Body)
	}
	htmxRequest := httptest.NewRequest(http.MethodGet, "/admin/users?q=ada-code", nil)
	htmxRequest.Header.Set("HX-Request", "true")
	htmx := httptest.NewRecorder()
	srv.showPeople(htmx, htmxRequest, http.StatusOK, actor, session, "")
	if htmx.Code != http.StatusOK || !strings.Contains(htmx.Body.String(), `id="people-results"`) ||
		!strings.Contains(htmx.Body.String(), "ada@example.com") {
		t.Fatalf("HTMX People list: %d %s", htmx.Code, htmx.Body)
	}
}

func TestPeopleDetailShowsEffectiveRolesAndAppReasons(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "root@example.com", true)
	person := mustUser(t, store, "person@example.com", false)
	if _, err := store.db.Exec(`UPDATE users SET github = 'person-gh', github_id = 71 WHERE id = ?`, person.ID); err != nil {
		t.Fatal(err)
	}
	org, err := store.CreateOrg("design", "Design")
	if err != nil {
		t.Fatal(err)
	}
	cohort, err := store.CreateCohort(org.ID, "winter", "Winter studio")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetMember(cohort.ID, person.ID, RoleStudent); err != nil {
		t.Fatal(err)
	}
	if err := store.SetOrgAdminWithAudit(admin.ID, org.ID, person.ID); err != nil {
		t.Fatal(err)
	}
	app, _, err := store.CreateClient("Studio app", "https://studio.example/callback", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id) VALUES (?, 'user', ?)`, app.ID, person.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordAuditWithDetail(&person.ID, "app_access_denied", "client", app.ID, "Old access refusal"); err != nil {
		t.Fatal(err)
	}

	data, err := srv.managedUser(person.ID, Session{CSRF: "csrf-value"})
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Cohorts) != 1 || data.Cohorts[0].Role != RoleInstructor || !data.Cohorts[0].Inherited {
		t.Fatalf("effective cohort role not reflected: %+v", data.Cohorts)
	}
	if len(data.Apps) != 1 || !data.Apps[0].Allowed || !data.Apps[0].Direct ||
		data.Apps[0].Reason != "Access granted directly to this user." {
		t.Fatalf("app access reason missing: %+v", data.Apps)
	}
	if len(data.Activity) == 0 || data.Activity[0].Action != "app_access_denied" {
		t.Fatalf("person activity missing refusal event: %+v", data.Activity)
	}

	cookie, csrf := login(t, srv, store, admin.Email)
	base := fmt.Sprintf("/admin/users/%d", person.ID)
	page := do(t, srv, request{method: http.MethodGet, path: base, cookie: cookie})
	for _, text := range []string{"Cohorts and roles", "admin through organization", "App access",
		"Access granted directly to this user.", "Recent activity", "Old access refusal", "Sign out everywhere"} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), text) {
			t.Fatalf("person page missing %q: %d %s", text, page.Code, page.Body)
		}
	}
	for _, htmx := range []bool{false, true} {
		w := do(t, srv, request{method: http.MethodPost, path: base + "/edit", cookie: cookie, htmx: htmx,
			form: url.Values{"csrf": {csrf}, "email": {"bad address"}, "name": {"Name"}}})
		if w.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid edit (HTMX=%v): %d %s", htmx, w.Code, w.Body)
		}
		if htmx && w.Header().Get("HX-Retarget") != "#form-error" {
			t.Fatalf("invalid HTMX edit did not target form error: %v", w.Header())
		}
	}
}

func TestPersonCohortAndAccountActions(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "root@example.com", true)
	person := mustUser(t, store, "person@example.com", false)
	otherAdmin := mustUser(t, store, "other-admin@example.com", true)
	org, err := store.CreateOrg("courses", "Courses")
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.CreateCohort(org.ID, "first", "First course")
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.CreateCohort(org.ID, "second", "Second course")
	if err != nil {
		t.Fatal(err)
	}
	cookie, csrf := login(t, srv, store, admin.Email)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /admin/users/{id}/cohorts", srv.requireSuperAdmin(srv.handleAddPersonCohort))
	mux.HandleFunc("POST /admin/users/{id}/cohorts/{cohortID}/remove", srv.requireSuperAdmin(srv.handleRemovePersonCohort))
	mux.HandleFunc("POST /admin/users/{id}/sign-out-everywhere", srv.requireSuperAdmin(srv.handleSignOutPersonEverywhere))
	mux.HandleFunc("POST /admin/users/{id}/super-admin", srv.requireSuperAdmin(srv.handleSetPersonSuperAdmin))

	firstForm := url.Values{"csrf": {csrf}, "cohort_id": {strconv.FormatInt(first.ID, 10)}, "role": {RoleStudent}}
	w := do(t, mux, request{method: http.MethodPost, path: fmt.Sprintf("/admin/users/%d/cohorts", person.ID), cookie: cookie, form: firstForm})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != fmt.Sprintf("/admin/users/%d", person.ID) {
		t.Fatalf("normal add-to-cohort: %d %v %s", w.Code, w.Header(), w.Body)
	}
	secondForm := url.Values{"csrf": {csrf}, "cohort_id": {strconv.FormatInt(second.ID, 10)}, "role": {RoleInstructor}}
	w = do(t, mux, request{method: http.MethodPost, path: fmt.Sprintf("/admin/users/%d/cohorts", person.ID), cookie: cookie, htmx: true, form: secondForm})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Second course") || !strings.Contains(w.Body.String(), "instructor") {
		t.Fatalf("HTMX add-to-cohort: %d %s", w.Code, w.Body)
	}
	for _, htmx := range []bool{false, true} {
		w = do(t, mux, request{method: http.MethodPost, path: fmt.Sprintf("/admin/users/%d/cohorts", person.ID), cookie: cookie, htmx: htmx,
			form: url.Values{"csrf": {csrf}, "cohort_id": {"not-an-id"}, "role": {RoleStudent}}})
		if w.Code != http.StatusUnprocessableEntity || htmx && w.Header().Get("HX-Retarget") != "#form-error" {
			t.Fatalf("invalid add-to-cohort (HTMX=%v): %d %v %s", htmx, w.Code, w.Header(), w.Body)
		}
	}

	w = do(t, mux, request{method: http.MethodPost, path: fmt.Sprintf("/admin/users/%d/cohorts/%d/remove", person.ID, first.ID),
		cookie: cookie, form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("normal remove-from-cohort: %d %s", w.Code, w.Body)
	}
	if _, err := store.MemberRole(first.ID, person.ID); err != ErrNotFound {
		t.Fatalf("removed cohort membership remains: %v", err)
	}

	w = do(t, mux, request{method: http.MethodPost, path: fmt.Sprintf("/admin/users/%d/super-admin", person.ID), cookie: cookie,
		form: url.Values{"csrf": {csrf}, "enabled": {"true"}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("make super admin: %d %s", w.Code, w.Body)
	}
	person, err = store.UserByID(person.ID)
	if err != nil || !person.SuperAdmin {
		t.Fatalf("super admin change not persisted: %+v %v", person, err)
	}
	w = do(t, mux, request{method: http.MethodPost, path: fmt.Sprintf("/admin/users/%d/super-admin", person.ID), cookie: cookie, htmx: true,
		form: url.Values{"csrf": {csrf}, "enabled": {"false"}}})
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "super admin</span>") {
		t.Fatalf("HTMX remove super admin: %d %s", w.Code, w.Body)
	}
	targetCookie, _ := login(t, srv, store, otherAdmin.Email)
	w = do(t, mux, request{method: http.MethodPost, path: fmt.Sprintf("/admin/users/%d/sign-out-everywhere", otherAdmin.ID), cookie: cookie,
		form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("sign out everywhere: %d %s", w.Code, w.Body)
	}
	if _, err := store.SessionByToken(targetCookie); err != ErrNotFound {
		t.Fatalf("target session was not revoked: %v", err)
	}

	w = do(t, mux, request{method: http.MethodPost, path: fmt.Sprintf("/admin/users/%d/super-admin", otherAdmin.ID), cookie: cookie,
		form: url.Values{"csrf": {csrf}, "enabled": {"false"}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("remove other super admin: %d %s", w.Code, w.Body)
	}
	otherAdmin, err = store.UserByID(otherAdmin.ID)
	if err != nil || otherAdmin.SuperAdmin {
		t.Fatalf("other super admin removal not persisted: %+v %v", otherAdmin, err)
	}
	for _, htmx := range []bool{false, true} {
		w = do(t, mux, request{method: http.MethodPost, path: fmt.Sprintf("/admin/users/%d/super-admin", admin.ID), cookie: cookie, htmx: htmx,
			form: url.Values{"csrf": {csrf}, "enabled": {"false"}}})
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "at least one active super admin must remain") ||
			htmx && w.Header().Get("HX-Retarget") != "#form-error" {
			t.Fatalf("remove last super admin (HTMX=%v): %d %v %s", htmx, w.Code, w.Header(), w.Body)
		}
		admin, err = store.UserByID(admin.ID)
		if err != nil || !admin.SuperAdmin {
			t.Fatalf("last super admin removal persisted (HTMX=%v): %+v %v", htmx, admin, err)
		}
	}
}
