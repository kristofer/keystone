package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// A mock cohort can be imported in one CSV: test GitHub identities (auto or
// chosen) and initial passwords, so mock people can sign in straight away.
func TestCSVImportMockCohort(t *testing.T) {
	s, store, _ := newTestServer(t)
	store.testGitHub = testGitHub{prefix: "twaifake"}
	admin := mustUser(t, store, "admin@example.com", true)
	existing := mustUser(t, store, "existing@example.com", false)
	holder := mustUser(t, store, "holder@example.com", false)
	if _, err := store.assignTestGitHub(admin.ID, holder.ID, "twaifake4"); err != nil {
		t.Fatal(err)
	}
	org, _ := store.CreateOrg("zcw", "Zip Code")
	cohort, _ := store.CreateCohort(org.ID, "mock", "Mock")
	cookie, csrf := login(t, s, store, admin.Email)
	h := csvTestHandler(s)
	base := fmt.Sprintf("/cohorts/%d/import", cohort.ID)

	csv := "email,name,role,github,password\n" +
		"m1@example.com,Mock One,student,auto,mockpass-one\n" +
		"m2@example.com,Mock Two,ta,TwaiFake9,mockpass-two\n" +
		"m3@example.com,Mock Three,,auto,\n" +
		"m4@example.com,Mock Four,,,mockpass-four\n" +
		"existing@example.com,Existing,,auto,mockpass-five\n" +
		"bad1@example.com,Real Login,,octocat,mockpass-six\n" +
		"bad2@example.com,Short,,auto,short\n" +
		"bad3@example.com,Taken,,twaifake4,mockpass-seven\n" +
		"bad4@example.com,Duplicate,,twaifake9,mockpass-eight\n"
	var payload string
	for _, htmx := range []bool{true, false} {
		w := do(t, h, request{method: "POST", path: base + "/preview", cookie: cookie, htmx: htmx, form: url.Values{"csrf": {csrf}, "csv": {csv}}})
		body := w.Body.String()
		if w.Code != http.StatusOK {
			t.Fatalf("preview: %d %s", w.Code, body)
		}
		for _, want := range []string{"New (4)", "Existing (1)", "Problems (4)", "twaifake9", "GitHub: auto", "password set",
			"GitHub and password are ignored for existing people", "not a test identity", "at least 8", "already in use", "repeated in this file"} {
			if !strings.Contains(body, want) {
				t.Errorf("preview lacks %q", want)
			}
		}
		if strings.Contains(body, "mockpass") {
			t.Fatal("preview reveals a password (page or hidden token)")
		}
		payload = csvInputValue(t, body, "preview")
	}

	w := do(t, h, request{method: "POST", path: base + "/confirm", cookie: cookie, form: url.Values{"csrf": {csrf}, "preview": {payload}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("confirm: %d %s", w.Code, w.Body)
	}
	results := do(t, h, request{method: "GET", path: w.Header().Get("Location"), cookie: cookie}).Body.String()
	if !strings.Contains(results, "3 created with a password") {
		t.Errorf("results: %s", results)
	}

	for email, want := range map[string]struct {
		status, github string
		id             int64
	}{
		"m1@example.com": {"active", "twaifake5", -5}, // after the highest in use (4)
		"m2@example.com": {"active", "twaifake9", -9},
		"m3@example.com": {"invited", "twaifake10", -10},
		"m4@example.com": {"active", "", 0},
	} {
		u, err := store.UserByEmail(email)
		if err != nil || u.Status != want.status || u.GitHub != want.github || (want.id == 0) != (u.GitHubID == nil) ||
			(u.GitHubID != nil && *u.GitHubID != want.id) {
			t.Errorf("%s = %+v %v", email, u, err)
		}
		if role, _ := store.MemberRole(cohort.ID, u.ID); role == "" {
			t.Errorf("%s not in the cohort", email)
		}
	}
	if role, _ := store.MemberRole(cohort.ID, mustByEmail(t, store, "m2@example.com").ID); role != RoleTA {
		t.Errorf("m2 role %q", role)
	}
	// Mock people sign in with their initial password; no invite went to them.
	if w := do(t, s, request{method: "POST", path: "/login", form: url.Values{"email": {"m1@example.com"}, "password": {"mockpass-one"}}}); w.Code != http.StatusSeeOther {
		t.Fatalf("mock sign-in: %d", w.Code)
	}
	var invites int
	store.db.QueryRow(`SELECT COUNT(*) FROM email_outbox WHERE to_addr IN ('m1@example.com', 'm2@example.com', 'm4@example.com')`).Scan(&invites)
	if invites != 0 {
		t.Fatalf("%d invites sent to people created with a password", invites)
	}
	// The existing person joined, but their account wasn't touched.
	ex, _ := store.UserByEmail(existing.Email)
	if ex.GitHub != "" || ex.PasswordHash != existing.PasswordHash {
		t.Fatalf("existing person changed: %+v", ex)
	}
	for _, email := range []string{"bad1@example.com", "bad2@example.com", "bad3@example.com", "bad4@example.com"} {
		if _, err := store.UserByEmail(email); err == nil {
			t.Errorf("%s imported", email)
		}
	}
	var assigned int
	store.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'github_test_identity_assigned'`).Scan(&assigned)
	if assigned != 4 { // holder + m1, m2, m3
		t.Fatalf("assignments audited: %d", assigned)
	}
}

func TestCSVImportMockColumnsNeedFlag(t *testing.T) {
	s, store, _ := newTestServer(t)
	admin := mustUser(t, store, "admin@example.com", true)
	org, _ := store.CreateOrg("zcw", "Zip Code")
	cohort, _ := store.CreateCohort(org.ID, "mock", "Mock")
	cookie, csrf := login(t, s, store, admin.Email)
	h := csvTestHandler(s)
	w := do(t, h, request{method: "POST", path: fmt.Sprintf("/cohorts/%d/import/preview", cohort.ID), cookie: cookie,
		form: url.Values{"csrf": {csrf}, "csv": {"email,name,github,password\nm1@example.com,Mock,auto,mockpass-one\nm2@example.com,Plain,,\n"}}})
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "New (1)") || !strings.Contains(body, "Problems (1)") ||
		!strings.Contains(body, "KEYSTONE_FAKE_GH") {
		t.Fatalf("flag off preview: %d %s", w.Code, body)
	}
}

func TestSeedTestGitHubIdentities(t *testing.T) {
	seed := `{"people": [{"email": "m1@example.com", "name": "Mock", "password": "devpassword123", "github": "twaifake3"}]}`
	_, store, _ := newTestServer(t)
	if _, err := seedFromFile(store, writeSeed(t, seed), "http://localhost:9210"); err == nil {
		t.Fatal("flag off: test identity seeded")
	}
	_, store, _ = newTestServer(t)
	store.testGitHub = testGitHub{prefix: "twaifake"}
	if ok, err := seedFromFile(store, writeSeed(t, seed), "http://localhost:9210"); err != nil || !ok {
		t.Fatalf("seed: %v %v", ok, err)
	}
	u, _ := store.UserByEmail("m1@example.com")
	if u.GitHub != "twaifake3" || u.GitHubID == nil || *u.GitHubID != -3 {
		t.Fatalf("seeded %+v", u)
	}
}

func mustByEmail(t *testing.T, store *Store, email string) User {
	t.Helper()
	u, err := store.UserByEmail(email)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
