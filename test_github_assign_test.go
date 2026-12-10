package main

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestAssignTestGitHubIdentity(t *testing.T) {
	srv, store, _ := newTestServer(t)
	store.testGitHub = testGitHub{prefix: "twaifake"}
	admin := mustUser(t, store, "admin@example.com", true)
	sam := mustUser(t, store, "sam@example.com", false)
	pat := mustUser(t, store, "pat@example.com", false)
	real := mustUser(t, store, "real@example.com", false)
	mustConnectTestGitHub(t, store, real)
	cookie, csrf := login(t, srv, store, admin.Email)
	path := func(u User) string { return "/admin/users/" + strconv.FormatInt(u.ID, 10) + "/github/test-identity" }
	identity := func(u User) (string, int64) {
		got, _ := store.UserByID(u.ID)
		if got.GitHubID == nil {
			return got.GitHub, 0
		}
		return got.GitHub, *got.GitHubID
	}

	// The person page offers it, and auto-assignment picks the next number.
	page := do(t, srv, request{method: "GET", path: "/admin/users/" + strconv.FormatInt(sam.ID, 10), cookie: cookie}).Body.String()
	if !strings.Contains(page, `action="`+path(sam)+`"`) {
		t.Fatal("person page lacks the assign form")
	}
	w := do(t, srv, request{method: "POST", path: path(sam), cookie: cookie, form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("assign: %d %s", w.Code, w.Body)
	}
	if login, id := identity(sam); login != "twaifake1" || id != -1 {
		t.Fatalf("assigned %q %d", login, id)
	}
	// A chosen number, typed in any case, is stored with the configured prefix.
	w = do(t, srv, request{method: "POST", path: path(pat), cookie: cookie, htmx: true, form: url.Values{"csrf": {csrf}, "login": {"TWAIFAKE7"}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `id="user-details"`) || !strings.Contains(w.Body.String(), "Test identity") {
		t.Fatalf("HTMX assign: %d %s", w.Code, w.Body)
	}
	if login, id := identity(pat); login != "twaifake7" || id != -7 {
		t.Fatalf("chosen %q %d", login, id)
	}
	if ok, reason, _ := store.checkAppAccess(store.db, pat.ID, "missing"); ok || reason == incompleteProfileReason {
		t.Fatalf("assigned identity not counted as connected: %q", reason)
	}
	// Next auto number follows the highest one in use.
	other := mustUser(t, store, "other@example.com", false)
	do(t, srv, request{method: "POST", path: path(other), cookie: cookie, form: url.Values{"csrf": {csrf}}})
	if login, _ := identity(other); login != "twaifake8" {
		t.Fatalf("next auto = %q", login)
	}

	// The person page and people list show the badge and don't link to GitHub.
	page = do(t, srv, request{method: "GET", path: "/admin/users/" + strconv.FormatInt(pat.ID, 10), cookie: cookie}).Body.String()
	people := do(t, srv, request{method: "GET", path: "/admin/users", cookie: cookie}).Body.String()
	for name, body := range map[string]string{"person page": page, "people list": people} {
		if !strings.Contains(body, "Test identity") || strings.Contains(body, "https://github.com/twaifake7") {
			t.Errorf("%s: badge or link wrong", name)
		}
	}
	if !strings.Contains(page, "Remove test identity") {
		t.Error("person page lacks Remove test identity")
	}

	for name, tc := range map[string]struct {
		u     User
		login string
	}{
		"already has one":  {sam, ""},
		"real GitHub":      {real, ""},
		"taken":            {mustUser(t, store, "x@example.com", false), "twaifake7"},
		"not in namespace": {mustUser(t, store, "y@example.com", false), "octocat"},
		"leading zero":     {mustUser(t, store, "z@example.com", false), "twaifake07"},
	} {
		w := do(t, srv, request{method: "POST", path: path(tc.u), cookie: cookie, form: url.Values{"csrf": {csrf}, "login": {tc.login}}})
		if w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", name, w.Code)
		}
		w = do(t, srv, request{method: "POST", path: path(tc.u), cookie: cookie, htmx: true, form: url.Values{"csrf": {csrf}, "login": {tc.login}}})
		if w.Code != http.StatusUnprocessableEntity || w.Header().Get("HX-Retarget") != "#form-error" {
			t.Errorf("%s (HTMX): %d %v", name, w.Code, w.Header())
		}
	}
	if login, id := identity(real); id <= 0 || login == "" {
		t.Fatal("real GitHub account was replaced")
	}
	if w := do(t, srv, request{method: "POST", path: path(pat), cookie: cookie, form: url.Values{}}); w.Code != http.StatusForbidden {
		t.Fatalf("without CSRF: %d", w.Code)
	}
	samCookie, samCSRF := login(t, srv, store, sam.Email)
	if w := do(t, srv, request{method: "POST", path: path(pat), cookie: samCookie, form: url.Values{"csrf": {samCSRF}}}); w.Code != http.StatusForbidden && w.Code != http.StatusNotFound {
		t.Fatalf("non-super-admin: %d", w.Code)
	}

	// Removing it uses the disconnect action and is audited as a test identity.
	w = do(t, srv, request{method: "POST", path: "/admin/users/" + strconv.FormatInt(pat.ID, 10) + "/github/disconnect", cookie: cookie, form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("remove: %d", w.Code)
	}
	if login, id := identity(pat); login != "" || id != 0 {
		t.Fatalf("after remove %q %d", login, id)
	}
	var assigned, removed int
	store.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'github_test_identity_assigned' AND target_id = ? AND detail = 'twaifake7'`, strconv.FormatInt(pat.ID, 10)).Scan(&assigned)
	store.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'github_test_identity_removed' AND target_id = ?`, strconv.FormatInt(pat.ID, 10)).Scan(&removed)
	if assigned != 1 || removed != 1 {
		t.Fatalf("audit: assigned %d removed %d", assigned, removed)
	}
	for _, a := range []string{"github_test_identity_assigned", "github_test_identity_removed"} {
		if changeTypes[a] != "person" {
			t.Errorf("%s missing from the change feed", a)
		}
	}

	// With the flag off nothing is offered and assignment is refused.
	store.testGitHub = testGitHub{}
	page = do(t, srv, request{method: "GET", path: "/admin/users/" + strconv.FormatInt(pat.ID, 10), cookie: cookie}).Body.String()
	if strings.Contains(page, `action="`+path(pat)+`"`) {
		t.Fatal("flag off: assign form offered")
	}
	if w := do(t, srv, request{method: "POST", path: path(pat), cookie: cookie, form: url.Values{"csrf": {csrf}}}); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("flag off: %d", w.Code)
	}
	// A leftover test identity is labelled as inactive.
	page = do(t, srv, request{method: "GET", path: "/admin/users/" + strconv.FormatInt(sam.ID, 10), cookie: cookie}).Body.String()
	if !strings.Contains(page, "Test identity") || !strings.Contains(page, "inactive") {
		t.Fatal("flag off: leftover test identity not labelled inactive")
	}
}
