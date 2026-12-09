package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestAdminNavigationAndCohortList(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "root@example.test", true)
	org, err := store.CreateOrg("example", "Example")
	if err != nil {
		t.Fatal(err)
	}
	cohort, err := store.CreateCohort(org.ID, "spring", "Spring")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`UPDATE cohorts SET archived_at = 1 WHERE id = ?`, cohort.ID); err != nil {
		t.Fatal(err)
	}
	cookie, _ := login(t, srv, store, admin.Email)
	w := do(t, srv, request{method: http.MethodGet, path: "/admin/cohorts", cookie: cookie})
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), ">Spring<") || !strings.Contains(w.Body.String(), "People") {
		t.Fatalf("cohort list: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: http.MethodGet, path: "/admin/cohorts?archived=1", cookie: cookie})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Spring") || !strings.Contains(w.Body.String(), "Archived") {
		t.Fatalf("archived list: %d %s", w.Code, w.Body)
	}
}
