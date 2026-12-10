package main

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestOpenStoreMigratesLegacyDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	legacy, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(schema); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO users (id, email, name, password_hash, super_admin, created_at)
		VALUES (7, 'legacy@example.com', 'Legacy User', 'hash', 0, 100)`); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO orgs (id, slug, name, created_at) VALUES (9, 'legacy-org', 'Legacy Org', 100)`); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO cohorts (id, org_id, slug, name, created_at)
		VALUES (11, 9, 'legacy-cohort', 'Legacy Cohort', 100)`); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO clients (id, name, secret_hash, redirect_uris, created_at)
		VALUES ('legacy-client', 'Legacy Client', '', 'https://example.com/cb', 100)`); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	assertColumn(t, store.db, "users", "status")
	assertColumn(t, store.db, "users", "status_before_disabled")
	assertColumn(t, store.db, "users", "last_login_at")
	assertColumn(t, store.db, "users", "login_history_known")
	assertColumn(t, store.db, "cohorts", "archived_at")
	assertColumn(t, store.db, "clients", "home_url")
	assertColumn(t, store.db, "clients", "description")
	assertColumn(t, store.db, "clients", "disabled_at")
	assertColumn(t, store.db, "app_grants", "client_id")
	assertColumn(t, store.db, "app_grants", "subject_type")
	assertColumn(t, store.db, "app_grants", "subject_id")
	assertColumn(t, store.db, "audit_log", "at")
	assertColumn(t, store.db, "audit_log", "detail")
	assertColumn(t, store.db, "users", "email_verified_at")
	assertColumn(t, store.db, "users", "force_password_change")
	assertTable(t, store.db, "audit_log")
	assertTable(t, store.db, "app_grants")
	assertTable(t, store.db, "email_tokens")
	assertTable(t, store.db, "email_outbox")

	var status string
	var lastLogin sql.NullInt64
	var loginHistoryKnown bool
	if err := store.db.QueryRow(`SELECT status, last_login_at, login_history_known FROM users WHERE id = 7`).
		Scan(&status, &lastLogin, &loginHistoryKnown); err != nil {
		t.Fatal(err)
	}
	if status != "active" || lastLogin.Valid || loginHistoryKnown {
		t.Fatalf("migrated user status/last_login_at/login_history_known = %q/%v/%v; want active/NULL/false",
			status, lastLogin, loginHistoryKnown)
	}
	var statusBeforeDisabled sql.NullString
	if err := store.db.QueryRow(`SELECT status_before_disabled FROM users WHERE id = 7`).Scan(&statusBeforeDisabled); err != nil {
		t.Fatal(err)
	}
	if statusBeforeDisabled.Valid {
		t.Fatalf("migrated user status_before_disabled = %q; want NULL", statusBeforeDisabled.String)
	}

	var archivedAt, disabledAt sql.NullInt64
	if err := store.db.QueryRow(`SELECT archived_at FROM cohorts WHERE id = 11`).Scan(&archivedAt); err != nil {
		t.Fatal(err)
	}
	if archivedAt.Valid {
		t.Fatalf("migrated cohort archived_at = %v; want NULL", archivedAt)
	}
	var homeURL, description string
	if err := store.db.QueryRow(`SELECT home_url, description, disabled_at FROM clients WHERE id = 'legacy-client'`).
		Scan(&homeURL, &description, &disabledAt); err != nil {
		t.Fatal(err)
	}
	if homeURL != "" || description != "" || disabledAt.Valid {
		t.Fatalf("migrated client metadata = %q/%q/%v; want empty/empty/NULL", homeURL, description, disabledAt)
	}

	var firstVersion, latestVersion, migrationCount int
	if err := store.db.QueryRow(`SELECT MIN(version), MAX(version), COUNT(*) FROM schema_migrations`).
		Scan(&firstVersion, &latestVersion, &migrationCount); err != nil {
		t.Fatal(err)
	}
	if firstVersion != 1 || latestVersion != currentSchemaVersion || migrationCount != currentSchemaVersion {
		t.Fatalf("migration range/count = %d..%d/%d, want 1..%d/%d",
			firstVersion, latestVersion, migrationCount, currentSchemaVersion, currentSchemaVersion)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenStore(path)
	if err != nil {
		t.Fatalf("reopen migrated database: %v", err)
	}
	defer store.Close()
	if err := store.db.QueryRow(`SELECT MIN(version), MAX(version), COUNT(*) FROM schema_migrations`).
		Scan(&firstVersion, &latestVersion, &migrationCount); err != nil {
		t.Fatal(err)
	}
	if firstVersion != 1 || latestVersion != currentSchemaVersion || migrationCount != currentSchemaVersion {
		t.Fatalf("migration range/count after reopen = %d..%d/%d, want 1..%d/%d",
			firstVersion, latestVersion, migrationCount, currentSchemaVersion, currentSchemaVersion)
	}
}

func TestAuditLogPreservesEventsWhenActorIsDeleted(t *testing.T) {
	_, store, _ := newTestServer(t)

	if _, err := store.db.Exec(`INSERT INTO users (email, name, password_hash, super_admin, created_at)
		VALUES ('actor@example.com', 'Actor', 'hash', 0, 100)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO audit_log (at, actor_user_id, action, target_type, target_id, detail)
		VALUES (123, 1, 'user_disabled', 'user', '7', 'account disabled by admin')`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`DELETE FROM users WHERE id = 1`); err != nil {
		t.Fatal(err)
	}

	var actorID sql.NullInt64
	var action, targetType, targetID string
	var at int64
	var detail string
	if err := store.db.QueryRow(`SELECT actor_user_id, action, target_type, target_id, at, detail
		FROM audit_log WHERE id = 1`).Scan(&actorID, &action, &targetType, &targetID, &at, &detail); err != nil {
		t.Fatal(err)
	}
	if actorID.Valid || action != "user_disabled" || targetType != "user" || targetID != "7" ||
		at != 123 || detail != "account disabled by admin" {
		t.Fatalf("audit row after actor deletion = %v/%q/%q/%q/%d/%q",
			actorID, action, targetType, targetID, at, detail)
	}
}

func TestAppGrantsEnforceValidSubjectsAndCascadeDeletion(t *testing.T) {
	_, store, _ := newTestServer(t)
	user := mustUser(t, store, "grant-user@example.com", false)
	if _, err := store.db.Exec(`INSERT INTO orgs (id, slug, name, created_at)
		VALUES (1, 'grant-org', 'Grant Org', 100)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO cohorts (id, org_id, slug, name, created_at)
		VALUES (1, 1, 'grant-cohort', 'Grant Cohort', 100)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO clients (id, name, redirect_uris, created_at)
		VALUES ('grant-app', 'Grant App', 'https://example.com/callback', 100)`); err != nil {
		t.Fatal(err)
	}

	for _, invalidGrant := range []struct {
		clientID    string
		subjectType string
		subjectID   int64
	}{
		{"grant-app", "group", 1},
		{"grant-app", "user", 999},
		{"grant-app", "cohort", 999},
		{"missing-app", "user", user.ID},
	} {
		_, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id) VALUES (?, ?, ?)`,
			invalidGrant.clientID, invalidGrant.subjectType, invalidGrant.subjectID)
		if err == nil {
			t.Errorf("insert invalid app grant (%q, %q, %d) succeeded", invalidGrant.clientID,
				invalidGrant.subjectType, invalidGrant.subjectID)
		}
	}

	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id)
		VALUES ('grant-app', 'user', ?)`, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id)
		VALUES ('grant-app', 'user', ?)`, user.ID); err == nil {
		t.Fatal("duplicate app grant succeeded")
	}
	if _, err := store.db.Exec(`UPDATE app_grants SET subject_id = 999 WHERE client_id = 'grant-app'`); err == nil {
		t.Fatal("update to nonexistent app grant subject succeeded")
	}
	if _, err := store.db.Exec(`DELETE FROM users WHERE id = ?`, user.ID); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM app_grants`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("app grant count after deleting its user = %d, want 0", count)
	}
	if _, err := store.db.Exec(`INSERT INTO users (id, email, name, password_hash, super_admin, created_at)
		VALUES (?, 'reused@example.com', 'Reused User', 'hash', 0, 101)`, user.ID); err != nil {
		t.Fatal(err)
	}
	mustConnectTestGitHub(t, store, User{ID: user.ID})
	allowed, reason, err := store.checkAppAccess(store.db, user.ID, "grant-app")
	if err != nil {
		t.Fatal(err)
	}
	if allowed || !strings.Contains(reason, "No access grant") {
		t.Fatalf("reused user id access = %t, %q; want denied for missing grant", allowed, reason)
	}

	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id)
		VALUES ('grant-app', 'cohort', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`DELETE FROM cohorts WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM app_grants`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("app grant count after deleting its cohort = %d, want 0", count)
	}
}

func TestConcurrentOpenStoreSerializesMigrations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "concurrent.db")
	const openers = 4
	errors := make(chan error, openers)
	for range openers {
		go func() {
			store, err := OpenStore(path)
			if err == nil {
				err = store.Close()
			}
			errors <- err
		}()
	}
	for range openers {
		if err := <-errors; err != nil {
			t.Fatalf("concurrent OpenStore: %v", err)
		}
	}

	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var count int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != currentSchemaVersion {
		t.Fatalf("migration count after concurrent opens = %d, want %d", count, currentSchemaVersion)
	}
}

func assertColumn(t *testing.T, db *sql.DB, table, column string) {
	t.Helper()
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, dataType string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatal(err)
		}
		if name == column {
			return
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	t.Fatalf("table %q does not have column %q", table, column)
}

func assertTable(t *testing.T, db *sql.DB, table string) {
	t.Helper()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("table %q count = %d, want 1", table, count)
	}
}
