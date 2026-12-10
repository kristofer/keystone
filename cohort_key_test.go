package main

import (
	"net/http"
	"strconv"
	"testing"
)

// Apps such as Horizon know a cohort by its org/cohort key, not Keystone's
// numeric ID, so /cohort/{org}/{cohort} redirects to the cohort's page.
func TestCohortByKeyRedirects(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "admin@example.com", true)
	student := mustUser(t, store, "sam@example.com", false)
	org, _ := store.CreateOrg("zcw", "Zip Code")
	cohort, _ := store.CreateCohort(org.ID, "java-2026", "Java 2026")
	if err := store.SetMember(cohort.ID, student.ID, RoleStudent); err != nil {
		t.Fatal(err)
	}

	// Signed out: sent to sign in, coming back to the same URL.
	w := do(t, srv, request{method: "GET", path: "/cohort/zcw/java-2026"})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?next=%2Fcohort%2Fzcw%2Fjava-2026" {
		t.Fatalf("signed out: %d %q", w.Code, w.Header().Get("Location"))
	}

	cookie, _ := login(t, srv, store, admin.Email)
	w = do(t, srv, request{method: "GET", path: "/cohort/zcw/java-2026", cookie: cookie})
	if want := "/cohorts/" + strconv.FormatInt(cohort.ID, 10); w.Code != http.StatusSeeOther || w.Header().Get("Location") != want {
		t.Fatalf("admin: %d %q, want %q", w.Code, w.Header().Get("Location"), want)
	}
	if w := do(t, srv, request{method: "GET", path: "/cohort/zcw/nope", cookie: cookie}); w.Code != http.StatusNotFound {
		t.Fatalf("unknown cohort: %d", w.Code)
	}
	if w := do(t, srv, request{method: "GET", path: "/cohort/nope/java-2026", cookie: cookie}); w.Code != http.StatusNotFound {
		t.Fatalf("unknown org: %d", w.Code)
	}

	// A student may not see the roster, so isn't told its ID either.
	cookie, _ = login(t, srv, store, student.Email)
	if w := do(t, srv, request{method: "GET", path: "/cohort/zcw/java-2026", cookie: cookie}); w.Code != http.StatusForbidden {
		t.Fatalf("student: %d", w.Code)
	}
}
