package main

import (
	"database/sql"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestCohortRolesMigrationRenamesAdminToInstructor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	legacy, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		schema,
		`INSERT INTO users (id, email, name, password_hash, super_admin, created_at) VALUES (1, 'i@example.com', 'Ivy', 'h', 0, 1), (2, 's@example.com', 'Sam', 'h', 0, 1)`,
		`INSERT INTO orgs (id, slug, name, created_at) VALUES (1, 'zcw', 'ZCW', 1)`,
		`INSERT INTO cohorts (id, org_id, slug, name, created_at) VALUES (1, 1, 'java', 'Java', 1)`,
		`INSERT INTO cohort_members (cohort_id, user_id, role) VALUES (1, 1, 'admin'), (1, 2, 'student')`,
	} {
		if _, err := legacy.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	legacy.Close()

	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if role, _ := store.MemberRole(1, 1); role != RoleInstructor {
		t.Fatalf("migrated admin role = %q, want instructor", role)
	}
	if role, _ := store.MemberRole(1, 2); role != RoleStudent {
		t.Fatalf("migrated student role = %q", role)
	}
	// The new constraint admits ta and instructor, and rejects admin.
	if _, err := store.db.Exec(`UPDATE cohort_members SET role = 'ta' WHERE user_id = 2`); err != nil {
		t.Fatalf("ta rejected: %v", err)
	}
	if _, err := store.db.Exec(`UPDATE cohort_members SET role = 'admin' WHERE user_id = 2`); err == nil {
		t.Fatal("legacy admin role still accepted")
	}
	// Membership still cascades when a cohort is deleted.
	if _, err := store.db.Exec(`DELETE FROM cohorts WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	var n int
	store.db.QueryRow(`SELECT COUNT(*) FROM cohort_members`).Scan(&n)
	if n != 0 {
		t.Fatalf("members after cohort delete = %d", n)
	}
}

func TestValidRoles(t *testing.T) {
	for _, role := range []string{"student", "ta", "instructor"} {
		if err := validRole(role); err != nil {
			t.Errorf("validRole(%q) = %v", role, err)
		}
	}
	for _, role := range []string{"admin", "", "Instructor", "teacher"} {
		if err := validRole(role); err == nil {
			t.Errorf("validRole(%q) accepted", role)
		}
	}
}

func TestCohortRolesRosterAccessAndClaims(t *testing.T) {
	srv, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	instructor := mustUser(t, store, "ivy@example.com", false)
	ta := mustUser(t, store, "tia@example.com", false)
	student := mustUser(t, store, "sam@example.com", false)
	org, _ := store.CreateOrgWithAudit(root.ID, "zcw", "ZCW")
	cohort, _ := store.CreateCohortWithAudit(root.ID, org.ID, "java", "Java")
	for user, role := range map[int64]string{instructor.ID: RoleInstructor, ta.ID: RoleTA, student.ID: RoleStudent} {
		if err := store.SetMemberWithAudit(root.ID, cohort.ID, user, role, ""); err != nil {
			t.Fatal(err)
		}
	}
	roster := "/cohorts/" + strconv.FormatInt(cohort.ID, 10)

	for email, want := range map[string]int{
		"ivy@example.com": http.StatusOK, "tia@example.com": http.StatusOK, "sam@example.com": http.StatusForbidden,
	} {
		cookie, _ := login(t, srv, store, email)
		if w := do(t, srv, request{method: http.MethodGet, path: roster, cookie: cookie}); w.Code != want {
			t.Errorf("%s roster view: %d, want %d", email, w.Code, want)
		}
		// Dashboard links the roster only for staff.
		w := do(t, srv, request{method: http.MethodGet, path: "/", cookie: cookie})
		if linked := strings.Contains(w.Body.String(), `href="`+roster+`"`); linked != (want == http.StatusOK) {
			t.Errorf("%s dashboard roster link = %v", email, linked)
		}
	}

	// TAs and instructors still cannot edit the roster; super admins can set the new roles.
	taCookie, taCSRF := login(t, srv, store, "tia@example.com")
	w := do(t, srv, request{method: http.MethodPost, path: roster + "/members", cookie: taCookie,
		form: url.Values{"csrf": {taCSRF}, "email": {"new@example.com"}, "name": {"New"}, "role": {"student"}}})
	if w.Code != http.StatusForbidden {
		t.Fatalf("ta roster edit: %d", w.Code)
	}
	rootCookie, rootCSRF := login(t, srv, store, "root@example.com")
	w = do(t, srv, request{method: http.MethodPost, path: roster + "/members", cookie: rootCookie,
		form: url.Values{"csrf": {rootCSRF}, "email": {"sam@example.com"}, "role": {"ta"}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("set ta role: %d %s", w.Code, w.Body)
	}
	if role, _ := store.MemberRole(cohort.ID, student.ID); role != RoleTA {
		t.Fatalf("role after edit = %q", role)
	}
	page := do(t, srv, request{method: http.MethodGet, path: roster, cookie: rootCookie}).Body.String()
	for _, opt := range []string{`value="student"`, `value="ta"`, `value="instructor"`} {
		if !strings.Contains(page, opt) {
			t.Errorf("roster page lacks role option %s", opt)
		}
	}
	if strings.Contains(page, `value="admin"`) {
		t.Error("roster page still offers the admin role")
	}

	// The cohorts claim carries the new role names; org admins' claim says instructor.
	claims, err := srv.userClaims(ta, "openid cohorts")
	if err != nil {
		t.Fatal(err)
	}
	cohorts := claims["cohorts"].([]CohortClaim)
	if len(cohorts) != 1 || cohorts[0].Role != "ta" {
		t.Fatalf("ta cohorts claim = %+v", cohorts)
	}
	if err := store.SetOrgAdminWithAudit(root.ID, org.ID, instructor.ID); err != nil {
		t.Fatal(err)
	}
	claims, _ = srv.userClaims(instructor, "openid cohorts")
	orgs := claims["orgs"].([]OrgAdminClaim)
	if len(orgs) != 1 || orgs[0].Role != "instructor" {
		t.Fatalf("org admin claim = %+v", orgs)
	}
}

func TestTAsDoNotSeeVerifyEmailAction(t *testing.T) {
	srv, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	instructor := mustUser(t, store, "ivy@example.com", false)
	ta := mustUser(t, store, "tia@example.com", false)
	invited, err := store.createInvitedUser("new@example.com", "New")
	if err != nil {
		t.Fatal(err)
	}
	org, _ := store.CreateOrgWithAudit(root.ID, "zcw", "ZCW")
	cohort, _ := store.CreateCohortWithAudit(root.ID, org.ID, "java", "Java")
	for user, role := range map[int64]string{instructor.ID: RoleInstructor, ta.ID: RoleTA, invited.ID: RoleStudent} {
		if err := store.SetMemberWithAudit(root.ID, cohort.ID, user, role, ""); err != nil {
			t.Fatal(err)
		}
	}
	roster := "/cohorts/" + strconv.FormatInt(cohort.ID, 10)
	verify := roster + "/members/" + strconv.FormatInt(invited.ID, 10) + "/verify-email"

	ivyCookie, _ := login(t, srv, store, "ivy@example.com")
	if page := do(t, srv, request{method: http.MethodGet, path: roster, cookie: ivyCookie}).Body.String(); !strings.Contains(page, verify) {
		t.Fatal("instructor roster lacks verify action")
	}
	tiaCookie, tiaCSRF := login(t, srv, store, "tia@example.com")
	if page := do(t, srv, request{method: http.MethodGet, path: roster, cookie: tiaCookie}).Body.String(); strings.Contains(page, verify) {
		t.Fatal("TA roster shows verify action")
	}
	w := do(t, srv, request{method: http.MethodPost, path: verify, cookie: tiaCookie,
		form: url.Values{"csrf": {tiaCSRF}, "email": {"new@example.com"}}})
	if w.Code == http.StatusSeeOther || w.Code == http.StatusOK {
		t.Fatalf("TA verified an email: %d", w.Code)
	}
}
