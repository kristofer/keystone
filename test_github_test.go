package main

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTestGitHubConfig(t *testing.T) {
	env := func(vals map[string]string) func(string) string { return func(k string) string { return vals[k] } }
	for name, tc := range map[string]struct {
		vals   map[string]string
		prefix string
		bad    bool
	}{
		"unset":          {vals: nil},
		"off":            {vals: map[string]string{"KEYSTONE_FAKE_GH": "off", "KEYSTONE_FAKE_GH_PATTERN": "twaifake"}},
		"on":             {vals: map[string]string{"KEYSTONE_FAKE_GH": "on", "KEYSTONE_FAKE_GH_PATTERN": "twaifake"}, prefix: "twaifake"},
		"true":           {vals: map[string]string{"KEYSTONE_FAKE_GH": "true", "KEYSTONE_FAKE_GH_PATTERN": "Mock-"}, prefix: "Mock-"},
		"typo in flag":   {vals: map[string]string{"KEYSTONE_FAKE_GH": "yes please", "KEYSTONE_FAKE_GH_PATTERN": "twaifake"}, bad: true},
		"no pattern":     {vals: map[string]string{"KEYSTONE_FAKE_GH": "on"}, bad: true},
		"short pattern":  {vals: map[string]string{"KEYSTONE_FAKE_GH": "on", "KEYSTONE_FAKE_GH_PATTERN": "tw"}, bad: true},
		"bad characters": {vals: map[string]string{"KEYSTONE_FAKE_GH": "on", "KEYSTONE_FAKE_GH_PATTERN": "twai_fake"}, bad: true},
		"leading hyphen": {vals: map[string]string{"KEYSTONE_FAKE_GH": "on", "KEYSTONE_FAKE_GH_PATTERN": "-twaifake"}, bad: true},
		"too long":       {vals: map[string]string{"KEYSTONE_FAKE_GH": "on", "KEYSTONE_FAKE_GH_PATTERN": strings.Repeat("a", 31)}, bad: true},
	} {
		cfg, err := testGitHubFromEnv(env(tc.vals))
		if tc.bad != (err != nil) || cfg.prefix != tc.prefix {
			t.Errorf("%s: config = %+v, %v", name, cfg, err)
		}
	}

	cfg := testGitHub{prefix: "twaifake"}
	for login, want := range map[string]int64{"twaifake1": 1, "TwaiFake42": 42, "twaifake": 0, "twaifake01": 0,
		"twaifake1x": 0, "xtwaifake1": 0, "twaifake99999999999999999999": 0, "octocat": 0} {
		if n, ok := cfg.number(login); n != want || ok != (want > 0) {
			t.Errorf("number(%q) = %d, %v; want %d", login, n, ok, want)
		}
	}
	if _, ok := (testGitHub{}).number("twaifake1"); ok {
		t.Error("disabled config matched a login")
	}
	id := func(n int64) *int64 { return &n }
	for _, tc := range []struct {
		cfg   testGitHub
		login string
		id    *int64
		want  bool
	}{
		{testGitHub{}, "octocat", id(12345), true},
		{testGitHub{}, "", id(12345), false},
		{testGitHub{}, "octocat", nil, false},
		{testGitHub{}, "twaifake1", id(-1), false}, // flag off: kill switch
		{cfg, "twaifake1", id(-1), true},
		{cfg, "TWAIFAKE1", id(-1), true},
		{cfg, "twaifake2", id(-1), false},                         // number and ID disagree
		{testGitHub{prefix: "other"}, "twaifake1", id(-1), false}, // prefix changed
		{cfg, "octocat", id(-1), false},
	} {
		if got := tc.cfg.connected(tc.login, tc.id); got != tc.want {
			t.Errorf("%+v connected(%q, %v) = %v", tc.cfg, tc.login, tc.id, got)
		}
	}
}

// A test identity counts as a connected GitHub account only while the flag is
// on; turning it off sends those people back to "Connect your GitHub account".
func TestTestGitHubIdentityGrantsAppAccess(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "admin@example.com", true)
	sam := mustUser(t, store, "sam@example.com", false)
	org, _ := store.CreateOrg("zcw", "Zip Code")
	cohort, _ := store.CreateCohort(org.ID, "mock", "Mock")
	if err := store.SetMember(cohort.ID, sam.ID, RoleStudent); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO clients (id, name, redirect_uris, created_at) VALUES ('app', 'App', 'https://example.com/cb', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`INSERT INTO app_grants (client_id, subject_type, subject_id) VALUES ('app', 'cohort', ?)`, cohort.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`UPDATE users SET github = 'twaifake1', github_id = -1 WHERE id = ?`, sam.ID); err != nil {
		t.Fatal(err)
	}

	store.testGitHub = testGitHub{prefix: "twaifake"}
	if ok, reason, err := store.checkAppAccess(store.db, sam.ID, "app"); err != nil || !ok {
		t.Fatalf("flag on: %v %q %v", ok, reason, err)
	}
	cookie, _ := login(t, srv, store, admin.Email)
	roster := func() string {
		return do(t, srv, request{method: "GET", path: "/cohorts/" + strconv.FormatInt(cohort.ID, 10), cookie: cookie}).Body.String()
	}
	if !strings.Contains(roster(), "0 haven't connected GitHub") {
		t.Fatal("flag on: roster counts the test identity as not connected")
	}
	people := do(t, srv, request{method: "GET", path: "/admin/users?profile=incomplete", cookie: cookie}).Body.String()
	if strings.Contains(people, "sam@example.com") {
		t.Fatal("flag on: test identity listed as an incomplete profile")
	}

	store.testGitHub = testGitHub{}
	if ok, reason, err := store.checkAppAccess(store.db, sam.ID, "app"); err != nil || ok || reason != incompleteProfileReason {
		t.Fatalf("flag off: %v %q %v", ok, reason, err)
	}
	people = do(t, srv, request{method: "GET", path: "/admin/users?profile=incomplete", cookie: cookie}).Body.String()
	if !strings.Contains(people, "sam@example.com") {
		t.Fatal("flag off: test identity not listed as an incomplete profile")
	}
	if !strings.Contains(roster(), "1 haven't connected GitHub") {
		t.Fatal("flag off: roster counts the test identity as connected")
	}
}

// While the flag is on, nobody can connect a real GitHub account whose login
// is in the test namespace, through the profile or an invitation.
func TestRealGitHubLoginInTestNamespaceRefused(t *testing.T) {
	srv, store, _ := newTestServer(t)
	store.testGitHub = testGitHub{prefix: "twaifake"}
	user := mustUser(t, store, "person@example.com", false)
	cookie, csrf := login(t, srv, store, user.Email)
	fakeGitHub(t, srv, "TwaiFake3", 98765)

	w := do(t, srv, request{method: "POST", path: "/github/connect", cookie: cookie, form: url.Values{"csrf": {csrf}, "next": {"/"}}})
	target, _ := url.Parse(w.Header().Get("Location"))
	w = do(t, srv, request{method: "GET", path: "/github/callback?code=good&state=" + url.QueryEscape(target.Query().Get("state")), cookie: cookie})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "reserved for test accounts") {
		t.Fatalf("connect = %d %s", w.Code, w.Body)
	}
	if u, _ := store.UserByID(user.ID); u.GitHub != "" || u.GitHubID != nil {
		t.Fatalf("test-namespace login connected: %+v", u)
	}

	invited, err := store.createInvitedUser("new@example.com", "New Person")
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.createEmailToken(invited.ID, "invite", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	state, browser := startGitHub(t, srv, "/set-password/github", url.Values{"token": {token}}, false)
	w = githubCallback(t, srv, state, browser, "")
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "reserved for test accounts") {
		t.Fatalf("invite = %d %s", w.Code, w.Body)
	}
	if u, _ := store.UserByID(invited.ID); u.Status != "invited" {
		t.Fatalf("invite consumed: %q", u.Status)
	}

	// With the flag off the namespace is ordinary.
	store.testGitHub = testGitHub{}
	state, browser = startGitHub(t, srv, "/set-password/github", url.Values{"token": {token}}, false)
	if w = githubCallback(t, srv, state, browser, ""); w.Code != http.StatusSeeOther {
		t.Fatalf("flag off invite = %d %s", w.Code, w.Body)
	}
}
