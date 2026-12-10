package main

import (
	"strings"
	"testing"
)

func TestCheckAppAccessOrderAndGrants(t *testing.T) {
	_, store, _ := newTestServer(t)

	user := mustUser(t, store, "student@example.com", false)
	admin := mustUser(t, store, "admin@example.com", true)
	mustConnectTestGitHub(t, store, user, admin)
	if _, err := store.db.Exec(`INSERT INTO orgs (id, slug, name, created_at)
		VALUES (1, 'org', 'Org', 100)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO cohorts (id, org_id, slug, name, created_at)
		VALUES (1, 1, 'cohort', 'Cohort', 100)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO cohort_members (cohort_id, user_id, role)
		VALUES (1, ?, 'student')`, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO clients (id, name, redirect_uris, created_at)
		VALUES ('app', 'App', 'https://example.com/callback', 100)`); err != nil {
		t.Fatal(err)
	}

	assertAccess := func(userID int64, clientID string, wantAllowed bool, wantReason string) {
		t.Helper()
		allowed, reason, err := store.checkAppAccess(store.db, userID, clientID)
		if err != nil {
			t.Fatalf("checkAppAccess(%d, %q): %v", userID, clientID, err)
		}
		if allowed != wantAllowed || !strings.Contains(reason, wantReason) {
			t.Fatalf("checkAppAccess(%d, %q) = %t, %q; want %t with reason containing %q",
				userID, clientID, allowed, reason, wantAllowed, wantReason)
		}
	}

	assertAccess(user.ID, "app", false, "No access grant")

	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id)
		VALUES ('app', 'user', ?)`, user.ID); err != nil {
		t.Fatal(err)
	}
	assertAccess(user.ID, "app", true, "direct")
	if _, err := store.db.Exec(`DELETE FROM app_grants WHERE client_id = 'app' AND subject_type = 'user' AND subject_id = ?`,
		user.ID); err != nil {
		t.Fatal(err)
	}
	assertAccess(user.ID, "app", false, "No access grant")

	if _, err := store.db.Exec(`UPDATE cohorts SET archived_at = 200 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id)
		VALUES ('app', 'cohort', 1)`); err != nil {
		t.Fatal(err)
	}
	assertAccess(user.ID, "app", true, "via cohort Cohort")
	if _, err := store.db.Exec(`DELETE FROM app_grants WHERE client_id = 'app' AND subject_type = 'cohort' AND subject_id = 1`); err != nil {
		t.Fatal(err)
	}
	assertAccess(user.ID, "app", false, "No access grant")

	assertAccess(admin.ID, "app", true, "Super admin")

	invited := mustUser(t, store, "invited@example.com", false)
	if _, err := store.db.Exec(`UPDATE users SET status = 'invited' WHERE id = ?`, invited.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id)
		VALUES ('app', 'user', ?)`, invited.ID); err != nil {
		t.Fatal(err)
	}
	assertAccess(invited.ID, "app", false, "not active yet")

	if _, err := store.db.Exec(`UPDATE clients SET disabled_at = 300 WHERE id = 'app'`); err != nil {
		t.Fatal(err)
	}
	assertAccess(admin.ID, "app", false, "application is disabled")
	if _, err := store.db.Exec(`UPDATE clients SET disabled_at = NULL WHERE id = 'app'`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`UPDATE users SET status = 'disabled' WHERE id = ?`, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id)
		VALUES ('app', 'user', ?)`, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`UPDATE clients SET disabled_at = 300 WHERE id = 'app'`); err != nil {
		t.Fatal(err)
	}
	assertAccess(user.ID, "app", false, "account is disabled")
}
