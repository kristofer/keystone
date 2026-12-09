package main

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestCohortAdminRosterIsReadOnly(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "instructor@example.com", false)
	student := mustUser(t, store, "student@example.com", false)
	org, err := store.CreateOrg("school", "School")
	if err != nil {
		t.Fatal(err)
	}

	cohort, err := store.CreateCohort(org.ID, "class", "Class")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetMember(cohort.ID, admin.ID, RoleInstructor); err != nil {
		t.Fatal(err)
	}
	if err := store.SetMember(cohort.ID, student.ID, RoleStudent); err != nil {
		t.Fatal(err)
	}
	cookie, csrf := login(t, srv, store, admin.Email)
	path := "/cohorts/" + strconv.FormatInt(cohort.ID, 10)
	w := do(t, srv, request{method: "GET", path: path, cookie: cookie})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), student.Email) || strings.Contains(w.Body.String(), "Save member") || strings.Contains(w.Body.String(), ">Remove</button>") {
		t.Fatalf("read-only roster: %d %s", w.Code, w.Body)
	}
	for _, htmx := range []bool{false, true} {
		w = do(t, srv, request{method: "POST", path: path + "/members", cookie: cookie, htmx: htmx,
			form: url.Values{"csrf": {csrf}, "email": {student.Email}, "role": {RoleInstructor}}})
		if w.Code != http.StatusForbidden {
			t.Fatalf("roster update htmx=%v: %d %s", htmx, w.Code, w.Body)
		}
		w = do(t, srv, request{method: "POST", path: path + "/members/" + strconv.FormatInt(student.ID, 10) + "/remove", cookie: cookie, htmx: htmx,
			form: url.Values{"csrf": {csrf}}})
		if w.Code != http.StatusForbidden {
			t.Fatalf("roster removal htmx=%v: %d %s", htmx, w.Code, w.Body)
		}
	}
	role, err := store.MemberRole(cohort.ID, student.ID)
	if err != nil || role != RoleStudent {
		t.Fatalf("student role changed: %q, %v", role, err)
	}
}

func TestOrgAdminCanViewOrgRosters(t *testing.T) {
	srv, store, _ := newTestServer(t)
	lead := mustUser(t, store, "lead@example.com", false)
	student := mustUser(t, store, "student@example.com", false)
	org, _ := store.CreateOrg("school", "School")
	other, _ := store.CreateOrg("other", "Other")
	cohort, _ := store.CreateCohort(org.ID, "class", "Class")
	otherCohort, _ := store.CreateCohort(other.ID, "other-class", "Other Class")
	if err := store.SetMember(cohort.ID, student.ID, RoleStudent); err != nil {
		t.Fatal(err)
	}
	if err := store.SetOrgAdminWithAudit(lead.ID, org.ID, lead.ID); err != nil {
		t.Fatal(err)
	}
	cookie, csrf := login(t, srv, store, lead.Email)
	w := do(t, srv, request{method: "GET", path: "/", cookie: cookie})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), student.Email) {
		t.Fatalf("org admin account roster: %d %s", w.Code, w.Body)
	}
	path := "/cohorts/" + strconv.FormatInt(cohort.ID, 10)
	w = do(t, srv, request{method: "GET", path: path, cookie: cookie})
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "Save member") {
		t.Fatalf("org admin roster: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "POST", path: path + "/members", cookie: cookie,
		form: url.Values{"csrf": {csrf}, "email": {student.Email}, "role": {RoleInstructor}}})
	if w.Code != http.StatusForbidden {
		t.Fatalf("org admin roster mutation: %d", w.Code)
	}
	w = do(t, srv, request{method: "GET", path: "/cohorts/" + strconv.FormatInt(otherCohort.ID, 10), cookie: cookie})
	if w.Code != http.StatusForbidden {
		t.Fatalf("other organization's roster: %d", w.Code)
	}
}
