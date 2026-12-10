package main

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

type signupFixture struct {
	srv    *Server
	store  *Store
	root   User
	org    Org
	cohort Cohort
	app    App
}

func newSignupFixture(t *testing.T) signupFixture {
	t.Helper()
	srv, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	org, err := store.CreateOrgWithAudit(root.ID, "public-learners", "Public Learners")
	if err != nil {
		t.Fatal(err)
	}
	cohort, err := store.CreateCohortWithAudit(root.ID, org.ID, "everyone", "Everyone")
	if err != nil {
		t.Fatal(err)
	}
	app, _, err := store.createApp(root.ID, "Horizon", testRedirect, "https://learn.example/", "", true)
	if err != nil {
		t.Fatal(err)
	}
	return signupFixture{srv: srv, store: store, root: root, org: org, cohort: cohort, app: app}
}

func (f signupFixture) enable(t *testing.T) {
	t.Helper()
	if err := f.store.setOrgSignupCohort(f.root.ID, f.org.ID, f.cohort.ID); err != nil {
		t.Fatal(err)
	}
}

func (f signupFixture) outboxFor(t *testing.T, email string) int {
	t.Helper()
	var n int
	if err := f.store.db.QueryRow(`SELECT COUNT(*) FROM email_outbox WHERE to_addr = ? AND template = 'invite'`, email).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestOrgSignupSetting(t *testing.T) {
	f := newSignupFixture(t)
	other, _ := f.store.CreateOrgWithAudit(f.root.ID, "zcw", "ZCW")
	foreign, _ := f.store.CreateCohortWithAudit(f.root.ID, other.ID, "java", "Java")
	cookie, csrf := login(t, f.srv, f.store, "root@example.com")
	settings := "/admin/orgs/" + strconv.FormatInt(f.org.ID, 10) + "/settings"
	path := "/admin/orgs/" + strconv.FormatInt(f.org.ID, 10) + "/signup"

	page := do(t, f.srv, request{method: http.MethodGet, path: settings, cookie: cookie}).Body.String()
	if !strings.Contains(page, `action="`+path+`"`) || !strings.Contains(page, ">Everyone<") {
		t.Fatal("org settings lack the public sign-up form")
	}
	w := do(t, f.srv, request{method: http.MethodPost, path: path, cookie: cookie,
		form: url.Values{"csrf": {csrf}, "cohort_id": {strconv.FormatInt(f.cohort.ID, 10)}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("enable sign-up (form): %d %s", w.Code, w.Body)
	}
	if id, _ := f.store.orgSignupCohort(f.org.ID); id != f.cohort.ID {
		t.Fatalf("sign-up cohort = %d", id)
	}
	if n := auditCountTarget(t, f.store, "org_signup_updated", "org", strconv.FormatInt(f.org.ID, 10)); n != 1 {
		t.Fatalf("audit count = %d", n)
	}
	page = do(t, f.srv, request{method: http.MethodGet, path: settings, cookie: cookie}).Body.String()
	if !strings.Contains(page, "/signup/public-learners") {
		t.Fatal("settings do not show the sign-up link")
	}
	w = do(t, f.srv, request{method: http.MethodPost, path: path, cookie: cookie, htmx: true,
		form: url.Values{"csrf": {csrf}, "cohort_id": {""}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `action="`+path+`"`) {
		t.Fatalf("disable sign-up (htmx): %d", w.Code)
	}
	if id, _ := f.store.orgSignupCohort(f.org.ID); id != 0 {
		t.Fatalf("sign-up cohort after disabling = %d", id)
	}
	// A cohort from another org, or an archived one, is refused.
	w = do(t, f.srv, request{method: http.MethodPost, path: path, cookie: cookie,
		form: url.Values{"csrf": {csrf}, "cohort_id": {strconv.FormatInt(foreign.ID, 10)}}})
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("foreign cohort: %d", w.Code)
	}
	archived := true
	if err := f.srv.updateCohort(f.cohort.ID, f.root.ID, "", &archived); err != nil {
		t.Fatal(err)
	}
	w = do(t, f.srv, request{method: http.MethodPost, path: path, cookie: cookie, htmx: true,
		form: url.Values{"csrf": {csrf}, "cohort_id": {strconv.FormatInt(f.cohort.ID, 10)}}})
	if w.Code != http.StatusUnprocessableEntity || w.Header().Get("HX-Retarget") != "#form-error" {
		t.Fatalf("archived cohort (htmx): %d", w.Code)
	}
}

func TestPublicSignup(t *testing.T) {
	f := newSignupFixture(t)
	if w := do(t, f.srv, request{method: http.MethodGet, path: "/signup/public-learners"}); w.Code != http.StatusNotFound {
		t.Fatalf("disabled sign-up page: %d", w.Code)
	}
	if w := do(t, f.srv, request{method: http.MethodPost, path: "/signup/public-learners",
		form: url.Values{"email": {"a@example.com"}, "name": {"A"}}}); w.Code != http.StatusNotFound {
		t.Fatalf("disabled sign-up post: %d", w.Code)
	}
	f.enable(t)

	page := do(t, f.srv, request{method: http.MethodGet, path: "/signup/public-learners?client_id=" + f.app.ID})
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Public Learners") ||
		!strings.Contains(page.Body.String(), `value="`+f.app.ID+`"`) {
		t.Fatalf("sign-up page: %d", page.Code)
	}

	// New person: an invited account in the sign-up cohort, with an invite email.
	w := do(t, f.srv, request{method: http.MethodPost, path: "/signup/public-learners",
		form: url.Values{"email": {"New@Example.com"}, "name": {"New Learner"}, "client_id": {f.app.ID}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Check your email") {
		t.Fatalf("sign up: %d %s", w.Code, w.Body)
	}
	u, err := f.store.UserByEmail("new@example.com")
	if err != nil || u.Status != "invited" || u.Name != "New Learner" {
		t.Fatalf("signed-up user = %+v %v", u, err)
	}
	if role, _ := f.store.MemberRole(f.cohort.ID, u.ID); role != RoleStudent {
		t.Fatalf("sign-up membership = %q", role)
	}
	if f.outboxFor(t, "new@example.com") != 1 {
		t.Fatal("no invite queued")
	}
	if n := auditCountTarget(t, f.store, "user_signed_up", "user", strconv.FormatInt(u.ID, 10)); n != 1 {
		t.Fatalf("sign-up audit = %d", n)
	}

	// Same email again (still invited): same answer, a fresh invite, no duplicate.
	w = do(t, f.srv, request{method: http.MethodPost, path: "/signup/public-learners",
		form: url.Values{"email": {"new@example.com"}, "name": {"Again"}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Check your email") || f.outboxFor(t, "new@example.com") != 2 {
		t.Fatalf("repeat sign-up: %d", w.Code)
	}
	// Existing active account: same answer, nothing sent, no membership added.
	existing := mustUser(t, f.store, "member@example.com", false)
	w = do(t, f.srv, request{method: http.MethodPost, path: "/signup/public-learners",
		form: url.Values{"email": {"member@example.com"}, "name": {"Member"}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Check your email") || f.outboxFor(t, "member@example.com") != 0 {
		t.Fatalf("existing account sign-up: %d", w.Code)
	}
	if _, err := f.store.MemberRole(f.cohort.ID, existing.ID); err != ErrNotFound {
		t.Fatal("existing account was added to the sign-up cohort")
	}

	// Invalid input: 422 with the form again; HTMX errors go to #form-error.
	w = do(t, f.srv, request{method: http.MethodPost, path: "/signup/public-learners",
		form: url.Values{"email": {"not-an-email"}, "name": {"X"}}})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `action="/signup/public-learners"`) {
		t.Fatalf("invalid email: %d", w.Code)
	}
	w = do(t, f.srv, request{method: http.MethodPost, path: "/signup/public-learners", htmx: true,
		form: url.Values{"email": {"ok@example.com"}, "name": {""}}})
	if w.Code != http.StatusUnprocessableEntity || w.Header().Get("HX-Retarget") != "#form-error" {
		t.Fatalf("invalid name (htmx): %d", w.Code)
	}
	// An unknown app is ignored rather than stored.
	do(t, f.srv, request{method: http.MethodPost, path: "/signup/public-learners",
		form: url.Values{"email": {"other@example.com"}, "name": {"Other"}, "client_id": {"nope"}}})
	if other, _ := f.store.UserByEmail("other@example.com"); other.ID == 0 || f.store.signupClient(other.ID) != "" {
		t.Fatal("unknown client stored for return")
	}
	// Unknown org.
	if w := do(t, f.srv, request{method: http.MethodGet, path: "/signup/nope"}); w.Code != http.StatusNotFound {
		t.Fatalf("unknown org: %d", w.Code)
	}
}

func TestPublicSignupRateLimitAndContinueLink(t *testing.T) {
	f := newSignupFixture(t)
	f.enable(t)
	for i := 0; i < 3; i++ {
		if w := do(t, f.srv, request{method: http.MethodPost, path: "/signup/public-learners",
			form: url.Values{"email": {"limit@example.com"}, "name": {"Limit"}}}); w.Code != http.StatusOK {
			t.Fatalf("attempt %d: %d", i+1, w.Code)
		}
	}
	if w := do(t, f.srv, request{method: http.MethodPost, path: "/signup/public-learners",
		form: url.Values{"email": {"limit@example.com"}, "name": {"Limit"}}}); w.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt 4: %d", w.Code)
	}

	// After the invite is accepted, the dashboard offers the app once.
	do(t, f.srv, request{method: http.MethodPost, path: "/signup/public-learners",
		form: url.Values{"email": {"learner@example.com"}, "name": {"Learner"}, "client_id": {f.app.ID}}})
	u, _ := f.store.UserByEmail("learner@example.com")
	token, err := f.store.createEmailToken(u.ID, "invite", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.setEmailPassword(token, "password123"); err != nil {
		t.Fatal(err)
	}
	cookie, _ := login(t, f.srv, f.store, "learner@example.com")
	dash := do(t, f.srv, request{method: http.MethodGet, path: "/", cookie: cookie}).Body.String()
	if !strings.Contains(dash, `href="https://learn.example/"`) || !strings.Contains(dash, "Continue to Horizon") {
		t.Fatal("dashboard lacks the continue link after sign-up")
	}
	dash = do(t, f.srv, request{method: http.MethodGet, path: "/", cookie: cookie}).Body.String()
	if strings.Contains(dash, "Continue to Horizon") {
		t.Fatal("continue link shown twice")
	}
}

func auditCountTarget(t *testing.T, store *Store, action, targetType, targetID string) int {
	t.Helper()
	var n int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = ? AND target_type = ? AND target_id = ?`,
		action, targetType, targetID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
