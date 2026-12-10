package main

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testSeed = `{
  "orgs": [
    {"slug": "zcw", "name": "Zip Code Wilmington", "cohorts": [{"slug": "java-2026", "name": "Java 2026"}]},
    {"slug": "public-learners", "name": "Public Learners", "cohorts": [{"slug": "everyone", "name": "Everyone"}], "signup_cohort": "everyone"}
  ],
  "people": [
    {"email": "admin@example.com", "name": "Ada Admin", "password": "devpassword123", "super_admin": true},
    {"email": "ivy@example.com", "name": "Ivy Instructor", "password": "devpassword123", "github": "ivy-dev", "github_id": 101,
     "memberships": [{"cohort": "zcw/java-2026", "role": "instructor"}], "org_admin_of": ["zcw"]},
    {"email": "sam@example.com", "name": "Sam Student", "password": "devpassword123", "github": "sam-dev", "github_id": 102,
     "memberships": [{"cohort": "zcw/java-2026", "role": "student"}]}
  ],
  "apps": [
    {"id": "horizon-dev", "name": "Horizon (dev)", "secret": "horizon-dev-secret", "home_url": "http://localhost:8080/",
     "redirect_uris": ["http://localhost:8080/auth/callback"], "post_logout_uris": ["http://localhost:8080/"],
     "api_scopes": ["directory.read"], "grants": [{"cohort": "zcw/java-2026"}, {"person": "admin@example.com"}]},
    {"id": "billboard-dev", "name": "Billboard (dev)", "redirect_uris": ["http://localhost:8081/callback"]}
  ]
}`

func writeSeed(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "seed.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSeedEmptyDatabase(t *testing.T) {
	srv, store, _ := newTestServer(t)
	seeded, err := seedFromFile(store, writeSeed(t, testSeed), "http://localhost:9210")
	if err != nil || !seeded {
		t.Fatalf("seed = %v, %v", seeded, err)
	}

	ivy, err := store.UserByEmail("ivy@example.com")
	if err != nil || ivy.Status != "active" || ivy.GitHub != "ivy-dev" || ivy.GitHubID == nil || *ivy.GitHubID != 101 || ivy.EmailVerifiedAt == nil {
		t.Fatalf("seeded person = %+v %v", ivy, err)
	}
	ms, _ := store.Memberships(ivy.ID)
	if len(ms) != 1 || ms[0].Role != RoleInstructor || ms[0].Slug != "java-2026" {
		t.Fatalf("seeded memberships = %+v", ms)
	}
	if orgs, _ := store.OrgAdminClaims(ivy.ID); len(orgs) != 1 || orgs[0].Org != "zcw" {
		t.Fatalf("seeded org admin = %+v", orgs)
	}
	if admin, _ := store.UserByEmail("admin@example.com"); !admin.SuperAdmin {
		t.Fatal("super admin not seeded")
	}
	// Seeded people can sign in with their password.
	if w := do(t, srv, request{method: http.MethodPost, path: "/login",
		form: url.Values{"email": {"sam@example.com"}, "password": {"devpassword123"}}}); w.Code != http.StatusSeeOther {
		t.Fatalf("seeded sign-in: %d", w.Code)
	}

	// Apps keep their fixed IDs and secrets, scopes, post-sign-out URIs and grants.
	horizon, err := store.appByID("horizon-dev")
	if err != nil || !horizon.Confidential() || horizon.HomeURL != "http://localhost:8080/" ||
		!horizon.HasAPIScope("directory.read") || !horizon.HasPostLogoutURI("http://localhost:8080/") {
		t.Fatalf("seeded app = %+v %v", horizon, err)
	}
	code, body := serviceToken(t, srv, "horizon-dev", "horizon-dev-secret", "directory.read")
	if code != http.StatusOK {
		t.Fatalf("seeded app secret: %d %v", code, body)
	}
	sam, _ := store.UserByEmail("sam@example.com")
	if ok, reason, _ := store.checkAppAccess(store.db, sam.ID, "horizon-dev"); !ok {
		t.Fatalf("cohort grant not seeded: %s", reason)
	}
	billboard, err := store.appByID("billboard-dev")
	if err != nil || billboard.Confidential() {
		t.Fatalf("public app = %+v %v", billboard, err)
	}
	// Public sign-up is on for the public-learners org.
	if w := do(t, srv, request{method: http.MethodGet, path: "/signup/public-learners"}); w.Code != http.StatusOK {
		t.Fatalf("seeded sign-up: %d", w.Code)
	}

	// A second run is a no-op on a non-empty database.
	if seeded, err := seedFromFile(store, writeSeed(t, testSeed), "http://localhost:9210"); err != nil || seeded {
		t.Fatalf("second seed = %v, %v", seeded, err)
	}
}

func TestSeedRejectsBadInput(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":       `{`,
		"unknown field":  `{"orgz": []}`,
		"bad role":       `{"orgs":[{"slug":"a","name":"A","cohorts":[{"slug":"c","name":"C"}]}],"people":[{"email":"x@example.com","name":"X","password":"devpassword123","memberships":[{"cohort":"a/c","role":"admin"}]}]}`,
		"unknown cohort": `{"people":[{"email":"x@example.com","name":"X","password":"devpassword123","memberships":[{"cohort":"a/c","role":"student"}]}]}`,
		"bad redirect":   `{"apps":[{"id":"a","name":"A","redirect_uris":["http://evil.example/cb"]}]}`,
		"unknown scope":  `{"apps":[{"id":"a","name":"A","secret":"s3cret-s3cret","redirect_uris":["http://localhost/cb"],"api_scopes":["all"]}]}`,
		"short password": `{"people":[{"email":"x@example.com","name":"X","password":"short"}]}`,
	} {
		_, store, _ := newTestServer(t)
		if _, err := seedFromFile(store, writeSeed(t, body), "http://localhost:9210"); err == nil {
			t.Errorf("%s: accepted", name)
		}
		var n int
		store.db.QueryRow(`SELECT (SELECT COUNT(*) FROM users) + (SELECT COUNT(*) FROM orgs) + (SELECT COUNT(*) FROM clients)`).Scan(&n)
		if n != 0 {
			t.Errorf("%s: partial seed left %d rows", name, n)
		}
	}
}

func TestSeedRemoteIssuerGuard(t *testing.T) {
	_, store, _ := newTestServer(t)
	path := writeSeed(t, testSeed)
	if _, err := seedFromFile(store, path, "https://id.zipcode.rocks"); err == nil || !strings.Contains(err.Error(), "KEYSTONE_SEED_ALLOW_REMOTE") {
		t.Fatalf("remote issuer accepted: %v", err)
	}
	t.Setenv("KEYSTONE_SEED_ALLOW_REMOTE", "1")
	if seeded, err := seedFromFile(store, path, "https://id.zipcode.rocks"); err != nil || !seeded {
		t.Fatalf("allowed remote seed = %v, %v", seeded, err)
	}
}

func TestSampleDevSeedLoads(t *testing.T) {
	_, store, _ := newTestServer(t)
	if seeded, err := seedFromFile(store, "dev/seed.json", "http://localhost:9210"); err != nil || !seeded {
		t.Fatalf("dev/seed.json = %v, %v", seeded, err)
	}
}
