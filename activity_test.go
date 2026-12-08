package main

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestActivityRequiresSuperAdmin(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "member@example.test", false)
	super := mustUser(t, store, "root@example.test", true)

	anonymous := do(t, srv, request{method: http.MethodGet, path: "/admin/activity"})
	if anonymous.Code != http.StatusSeeOther {
		t.Fatalf("anonymous status = %d, want %d", anonymous.Code, http.StatusSeeOther)
	}

	memberCookie, _ := login(t, srv, store, user.Email)
	member := do(t, srv, request{method: http.MethodGet, path: "/admin/activity", cookie: memberCookie})
	if member.Code != http.StatusForbidden {
		t.Fatalf("member status = %d, want %d", member.Code, http.StatusForbidden)
	}

	superCookie, _ := login(t, srv, store, super.Email)
	admin := do(t, srv, request{method: http.MethodGet, path: "/admin/activity", cookie: superCookie})
	if admin.Code != http.StatusOK {
		t.Fatalf("super admin status = %d, want %d: %s", admin.Code, http.StatusOK, admin.Body)
	}
	if !strings.Contains(admin.Body.String(), "Activity") || !strings.Contains(admin.Body.String(), "No activity recorded") {
		t.Fatalf("unexpected activity page: %s", admin.Body)
	}
}

func TestAuditEventsAreNewestFirstAndKeepSanitizedDetails(t *testing.T) {
	_, store, _ := newTestServer(t)
	actor := mustUser(t, store, "root@example.test", true)
	first := time.Unix(1_800_000_000, 0)
	store.now = func() time.Time { return first }
	if err := store.RecordAuditWithDetail(&actor.ID, "org_created", "org", "1", "Example Org"); err != nil {
		t.Fatal(err)
	}
	store.now = func() time.Time { return first.Add(time.Minute) }
	if err := store.RecordAudit(nil, "system_event", "system", ""); err != nil {
		t.Fatal(err)
	}

	events, err := store.ListAuditEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}
	if events[0].Action != "system_event" || !events[0].CreatedAt.Equal(first.Add(time.Minute)) {
		t.Fatalf("newest event = %+v", events[0])
	}
	if events[1].Action != "org_created" || events[1].ActorUserID == nil ||
		*events[1].ActorUserID != actor.ID || events[1].ActorEmail != actor.Email ||
		events[1].Detail != "Example Org" {
		t.Fatalf("older event = %+v", events[1])
	}
}

func TestAdminMutationsAppearInActivityWithoutSecrets(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "root@example.test", true)
	cookie, csrf := login(t, srv, store, admin.Email)

	orgForm := url.Values{"csrf": {csrf}, "slug": {"example-org"}, "name": {"Example Org"}}
	w := do(t, srv, request{method: http.MethodPost, path: "/admin/orgs", cookie: cookie, form: orgForm})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create org: %d %s", w.Code, w.Body)
	}
	orgs, err := store.ListOrgs()
	if err != nil || len(orgs) != 1 {
		t.Fatalf("list orgs: %v %v", orgs, err)
	}
	cohortForm := url.Values{"csrf": {csrf}, "slug": {"autumn"}, "name": {"Autumn Cohort"}}
	w = do(t, srv, request{method: http.MethodPost, path: "/admin/orgs/" + strconv.FormatInt(orgs[0].ID, 10) + "/cohorts",
		cookie: cookie, form: cohortForm})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create cohort: %d %s", w.Code, w.Body)
	}
	cohorts, err := store.ListCohorts(orgs[0].ID)
	if err != nil || len(cohorts) != 1 {
		t.Fatalf("list cohorts: %v %v", cohorts, err)
	}

	secret := "must-never-appear-in-audit"
	memberForm := url.Values{
		"csrf": {csrf}, "email": {"new-member@example.test"}, "name": {"New Member"},
		"password": {secret}, "role": {RoleStudent},
	}
	memberPath := "/cohorts/" + strconv.FormatInt(cohorts[0].ID, 10) + "/members"
	w = do(t, srv, request{method: http.MethodPost, path: memberPath, cookie: cookie, form: memberForm})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("add member: %d %s", w.Code, w.Body)
	}
	existingMemberForm := url.Values{"csrf": {csrf}, "email": {"new-member@example.test"}, "role": {RoleStudent}}
	w = do(t, srv, request{method: http.MethodPost, path: memberPath, cookie: cookie, form: existingMemberForm})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("repeat same membership: %d %s", w.Code, w.Body)
	}
	var addedCount int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'cohort_member_added'`).Scan(&addedCount); err != nil {
		t.Fatal(err)
	}
	if addedCount != 1 {
		t.Fatalf("same-role membership produced %d add events, want 1", addedCount)
	}

	members, err := store.ListMembers(cohorts[0].ID)
	if err != nil || len(members) != 1 {
		t.Fatalf("list members: %v %v", members, err)
	}
	removePath := memberPath + "/" + strconv.FormatInt(members[0].User.ID, 10) + "/remove"
	w = do(t, srv, request{method: http.MethodPost, path: removePath, cookie: cookie,
		form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("remove member: %d %s", w.Code, w.Body)
	}

	page := do(t, srv, request{method: http.MethodGet, path: "/admin/activity", cookie: cookie})
	if page.Code != http.StatusOK {
		t.Fatalf("activity page: %d %s", page.Code, page.Body)
	}
	for _, action := range []string{"org_created", "cohort_created", "user_created", "cohort_member_added", "cohort_member_removed"} {
		if !strings.Contains(page.Body.String(), action) {
			t.Errorf("activity page missing %q: %s", action, page.Body)
		}
	}
	if !strings.Contains(page.Body.String(), "Example Org (example-org)") ||
		!strings.Contains(page.Body.String(), "New Member &lt;new-member@example.test&gt;") {
		t.Errorf("activity page missing sanitized details: %s", page.Body)
	}
	if strings.Contains(page.Body.String(), secret) {
		t.Fatalf("activity page exposed a password: %s", page.Body)
	}
}

func TestAuditFailureRollsBackAdminMutation(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "root@example.test", true)
	cookie, csrf := login(t, srv, store, admin.Email)

	if _, err := store.db.Exec(`CREATE TRIGGER reject_org_audit BEFORE INSERT ON audit_log
		WHEN NEW.action = 'org_created' BEGIN SELECT RAISE(FAIL, 'audit insert rejected'); END`); err != nil {
		t.Fatal(err)
	}
	w := do(t, srv, request{method: http.MethodPost, path: "/admin/orgs", cookie: cookie,
		form: url.Values{"csrf": {csrf}, "slug": {"unlogged-org"}, "name": {"Unlogged Org"}}})
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("create org with failed audit: %d %s", w.Code, w.Body)
	}
	orgs, err := store.ListOrgs()
	if err != nil {
		t.Fatal(err)
	}
	if len(orgs) != 0 {
		t.Fatalf("organization persisted despite audit failure: %+v", orgs)
	}

	if _, err := store.db.Exec(`DROP TRIGGER reject_org_audit`); err != nil {
		t.Fatal(err)
	}
	org, err := store.CreateOrg("member-org", "Member Org")
	if err != nil {
		t.Fatal(err)
	}
	cohort, err := store.CreateCohort(org.ID, "members", "Members")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`CREATE TRIGGER reject_membership_audit BEFORE INSERT ON audit_log
		WHEN NEW.action = 'cohort_member_added' BEGIN SELECT RAISE(FAIL, 'audit insert rejected'); END`); err != nil {
		t.Fatal(err)
	}
	memberForm := url.Values{
		"csrf": {csrf}, "email": {"rollback@example.test"}, "name": {"Rollback User"},
		"password": {"password123"}, "role": {RoleStudent},
	}
	w = do(t, srv, request{method: http.MethodPost, path: "/cohorts/" + strconv.FormatInt(cohort.ID, 10) + "/members",
		cookie: cookie, form: memberForm})
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("create member with failed audit: %d %s", w.Code, w.Body)
	}
	if _, err := store.UserByEmail("rollback@example.test"); err != ErrNotFound {
		t.Fatalf("new user persisted despite audit failure: %v", err)
	}
	members, err := store.ListMembers(cohort.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 0 {
		t.Fatalf("membership persisted despite audit failure: %+v", members)
	}
	var count int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action IN ('user_created', 'cohort_member_added')`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("partial audit events persisted: %d", count)
	}
}

func TestActivityPaginationShowsOlderEvents(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "root@example.test", true)
	cookie, _ := login(t, srv, store, admin.Email)
	tx, err := store.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 101; i++ {
		if err := recordAuditWithDetailAt(tx, nil, "test_event", "test", strconv.Itoa(i),
			"event-"+strconv.Itoa(i), int64(i)); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	newest := do(t, srv, request{method: http.MethodGet, path: "/admin/activity", cookie: cookie})
	if newest.Code != http.StatusOK || !strings.Contains(newest.Body.String(), "Older activity") ||
		!strings.Contains(newest.Body.String(), "event-101") || strings.Contains(newest.Body.String(), "event-1</td>") {
		t.Fatalf("first activity page: %d %s", newest.Code, newest.Body)
	}
	older := do(t, srv, request{method: http.MethodGet, path: "/admin/activity?page=2", cookie: cookie})
	if older.Code != http.StatusOK || !strings.Contains(older.Body.String(), "event-1</td>") ||
		!strings.Contains(older.Body.String(), "Newer activity") || strings.Contains(older.Body.String(), "Older activity") {
		t.Fatalf("second activity page: %d %s", older.Code, older.Body)
	}
}
