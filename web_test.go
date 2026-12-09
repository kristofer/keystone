package main

import (
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestOpenStoreRestrictsDatabasePermissions(t *testing.T) {
	path := t.TempDir() + "/keystone.db"
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.db.Ping(); err != nil {
		t.Fatal(err)
	}

	for _, file := range []string{path, path + "-wal", path + "-shm"} {
		info, err := os.Stat(file)
		if os.IsNotExist(err) && file != path {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got&0o077 != 0 {
			t.Errorf("%s permissions = %04o, want no group/other access", file, got)
		}
	}
}

func TestLoginAndLogout(t *testing.T) {
	srv, store, _ := newTestServer(t)
	mustUser(t, store, "ada@example.com", false)

	w := do(t, srv, request{method: "GET", path: "/"})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?next=%2F" {
		t.Fatalf("anonymous dashboard: %d %q", w.Code, w.Header().Get("Location"))
	}
	w = do(t, srv, request{method: "GET", path: "/login?next=/"})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="password"`) {
		t.Fatalf("login form: %d", w.Code)
	}

	w = do(t, srv, request{method: "POST", path: "/login", form: url.Values{"email": {"ada@example.com"}, "password": {"wrong-password"}}})
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "Invalid email or password") {
		t.Fatalf("bad password: %d", w.Code)
	}
	w = do(t, srv, request{method: "POST", path: "/login", form: url.Values{"email": {"nobody@example.com"}, "password": {"password123"}}})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unknown user: %d", w.Code)
	}

	// Off-site "next" targets are replaced with the dashboard.
	w = do(t, srv, request{method: "POST", path: "/login", form: url.Values{
		"email": {"ada@example.com"}, "password": {"password123"}, "next": {"//evil.example"}}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("next sanitization: %d %q", w.Code, w.Header().Get("Location"))
	}
	cookie := w.Result().Cookies()[0].Value
	sess, _ := store.SessionByToken(cookie)

	w = do(t, srv, request{method: "GET", path: "/", cookie: cookie})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "not enrolled in any cohorts") {
		t.Fatalf("dashboard: %d %s", w.Code, w.Body)
	}

	if w := do(t, srv, request{method: "POST", path: "/logout", cookie: cookie, form: url.Values{}}); w.Code != http.StatusForbidden {
		t.Fatalf("logout without CSRF: %d", w.Code)
	}
	w = do(t, srv, request{method: "POST", path: "/logout", cookie: cookie, form: url.Values{"csrf": {sess.CSRF}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("logout: %d", w.Code)
	}
	if _, err := store.SessionByToken(cookie); err != ErrNotFound {
		t.Fatalf("session survived logout: %v", err)
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/authorize?x=1":       "/authorize?x=1",
		"":                     "/",
		"https://evil.example": "/",
		"//evil.example":       "/",
		"/\\evil.example":      "/",
		"/\t/evil.example":     "/",
		"/%2F/evil.example":    "/%2F/evil.example",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSuperAdminManagesOrgsAndCohorts(t *testing.T) {
	srv, store, _ := newTestServer(t)
	mustUser(t, store, "root@example.com", true)
	cookie, csrf := login(t, srv, store, "root@example.com")

	// Normal form submission: POST/redirect/GET and persisted.
	w := do(t, srv, request{method: "POST", path: "/admin/orgs", cookie: cookie,
		form: url.Values{"csrf": {csrf}, "slug": {"codehavn"}, "name": {"CodeHavn"}}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/orgs" {
		t.Fatalf("create org: %d %s", w.Code, w.Body)
	}
	orgs, _ := store.ListOrgs()
	if len(orgs) != 1 || orgs[0].Slug != "codehavn" {
		t.Fatalf("orgs = %v", orgs)
	}
	w = do(t, srv, request{method: "GET", path: "/admin/orgs", cookie: cookie})
	if !strings.Contains(w.Body.String(), "CodeHavn") {
		t.Fatalf("org list missing new org")
	}

	// HTMX submission returns just the new list item; CSRF comes from the header.
	w = do(t, srv, request{method: "POST", path: "/admin/orgs", cookie: cookie, htmx: true,
		header: map[string]string{"X-CSRF-Token": csrf}, form: url.Values{"slug": {"acme"}, "name": {"Acme <Labs>"}}})
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.HasPrefix(body, "<li>") || strings.Contains(body, "<html") ||
		!strings.Contains(body, "Acme &lt;Labs&gt;") {
		t.Fatalf("htmx create org: %d %s", w.Code, body)
	}

	// Invalid input: full page with error for forms, error fragment for HTMX.
	w = do(t, srv, request{method: "POST", path: "/admin/orgs", cookie: cookie,
		form: url.Values{"csrf": {csrf}, "slug": {"Bad Slug"}, "name": {"x"}}})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "slug must be") || !strings.Contains(w.Body.String(), "<html") {
		t.Fatalf("invalid org form: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "POST", path: "/admin/orgs", cookie: cookie, htmx: true,
		header: map[string]string{"X-CSRF-Token": csrf}, form: url.Values{"slug": {"codehavn"}, "name": {"Dup"}}})
	if w.Code != http.StatusUnprocessableEntity || w.Header().Get("HX-Retarget") != "#form-error" || w.Body.String() != "That already exists." {
		t.Fatalf("duplicate org htmx: %d %q %s", w.Code, w.Header().Get("HX-Retarget"), w.Body)
	}

	orgPath := "/admin/orgs/" + strconv.FormatInt(orgs[0].ID, 10)
	w = do(t, srv, request{method: "POST", path: orgPath + "/cohorts", cookie: cookie,
		form: url.Values{"csrf": {csrf}, "slug": {"java-2026"}, "name": {"Java 2026"}}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != orgPath {
		t.Fatalf("create cohort: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "POST", path: orgPath + "/cohorts", cookie: cookie, htmx: true,
		header: map[string]string{"X-CSRF-Token": csrf}, form: url.Values{"slug": {"go-2026"}, "name": {"Go 2026"}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Go 2026") {
		t.Fatalf("htmx create cohort: %d %s", w.Code, w.Body)
	}
	cohorts, _ := store.ListCohorts(orgs[0].ID)
	if len(cohorts) != 2 {
		t.Fatalf("cohorts = %v", cohorts)
	}
	w = do(t, srv, request{method: "POST", path: "/admin/orgs/999/cohorts", cookie: cookie,
		form: url.Values{"csrf": {csrf}, "slug": {"x"}, "name": {"X"}}})
	if w.Code != http.StatusNotFound {
		t.Fatalf("cohort in missing org: %d", w.Code)
	}
	w = do(t, srv, request{method: "GET", path: orgPath, cookie: cookie})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Java 2026") {
		t.Fatalf("org page: %d", w.Code)
	}
}

func TestAdminPagesRequireSuperAdmin(t *testing.T) {
	srv, store, _ := newTestServer(t)
	mustUser(t, store, "ada@example.com", false)
	cookie, csrf := login(t, srv, store, "ada@example.com")
	for _, path := range []string{"/admin/orgs", "/admin/users", "/admin/clients"} {
		if w := do(t, srv, request{method: "GET", path: path, cookie: cookie}); w.Code != http.StatusForbidden {
			t.Errorf("GET %s: %d", path, w.Code)
		}
	}
	w := do(t, srv, request{method: "POST", path: "/admin/users", cookie: cookie,
		form: url.Values{"csrf": {csrf}, "email": {"x@example.com"}, "name": {"X"}, "super_admin": {"on"}}})
	if w.Code != http.StatusForbidden {
		t.Fatalf("non-admin created a user: %d", w.Code)
	}
	if _, err := store.UserByEmail("x@example.com"); err != ErrNotFound {
		t.Fatal("user should not exist")
	}
}

func TestSuperAdminCreatesUsersAndClients(t *testing.T) {
	srv, store, _ := newTestServer(t)
	mustUser(t, store, "root@example.com", true)
	cookie, csrf := login(t, srv, store, "root@example.com")

	w := do(t, srv, request{method: "POST", path: "/admin/users", cookie: cookie,
		form: url.Values{"csrf": {csrf}, "email": {"grace@example.com"}, "name": {"Grace"}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create user: %d %s", w.Code, w.Body)
	}
	grace, err := store.UserByEmail("grace@example.com")
	if err != nil || grace.Status != "invited" || grace.PasswordHash != "" {
		t.Fatalf("admin-created user = %+v, %v; want invited without admin-set password", grace, err)
	}
	var inviteCount int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM email_outbox WHERE user_id = ? AND template = 'invite'`, grace.ID).Scan(&inviteCount); err != nil || inviteCount != 1 {
		t.Fatalf("admin invite outbox rows = %d, %v; want one", inviteCount, err)
	}
	w = do(t, srv, request{method: "POST", path: "/admin/users", cookie: cookie,
		form: url.Values{"csrf": {csrf}, "email": {"not-an-email"}, "name": {"X"}}})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "valid email") {
		t.Fatalf("invalid email: %d", w.Code)
	}
	w = do(t, srv, request{method: "POST", path: "/admin/users", cookie: cookie, htmx: true,
		header: map[string]string{"X-CSRF-Token": csrf}, form: url.Values{"email": {"h@example.com"}}})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "name must") {
		t.Fatalf("invalid HTMX invitation: %d %s", w.Code, w.Body)
	}

	w = do(t, srv, request{method: "POST", path: "/admin/clients", cookie: cookie, form: url.Values{
		"csrf": {csrf}, "name": {"Grader"}, "redirect_uris": {"https://grader.codehavn.dev/cb\nhttp://localhost:3000/cb"}, "type": {"confidential"}}})
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), "shown only once") {
		t.Fatalf("create client: %d %s", w.Code, w.Body)
	}
	clients, _ := store.ListClients()
	if len(clients) != 1 || !clients[0].Confidential() || len(clients[0].RedirectURIs) != 2 {
		t.Fatalf("clients = %+v", clients)
	}
	// The secret is only displayed at creation time.
	if w := do(t, srv, request{method: "GET", path: "/admin/clients", cookie: cookie}); strings.Contains(w.Body.String(), "shown only once") {
		t.Fatal("secret shown again")
	}
	w = do(t, srv, request{method: "POST", path: "/admin/clients", cookie: cookie, htmx: true,
		header: map[string]string{"X-CSRF-Token": csrf}, form: url.Values{"name": {"SPA"}, "redirect_uris": {"https://spa.codehavn.dev/cb"}, "type": {"public"}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "public") || strings.Contains(w.Body.String(), "secret (shown") {
		t.Fatalf("htmx public client: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "POST", path: "/admin/clients", cookie: cookie, form: url.Values{
		"csrf": {csrf}, "name": {"Bad"}, "redirect_uris": {"http://insecure.example/cb"}}})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "only allowed for localhost") {
		t.Fatalf("insecure redirect: %d %s", w.Code, w.Body)
	}
}

func TestSuperAdminManagesMembers(t *testing.T) {
	srv, store, _ := newTestServer(t)
	org, _ := store.CreateOrg("codehavn", "CodeHavn")
	java, _ := store.CreateCohort(org.ID, "java-2026", "Java 2026")
	other, _ := store.CreateCohort(org.ID, "go-2026", "Go 2026")
	teacher := mustUser(t, store, "teacher@example.com", false)
	store.SetMember(java.ID, teacher.ID, RoleInstructor)
	existing := mustUser(t, store, "ada@example.com", false)
	store.SetMember(other.ID, existing.ID, RoleStudent)

	cookie, csrf := login(t, srv, store, "teacher@example.com")
	cohortPath := "/cohorts/" + strconv.FormatInt(java.ID, 10)

	w := do(t, srv, request{method: "GET", path: "/", cookie: cookie})
	if !strings.Contains(w.Body.String(), `href="`+cohortPath+`"`) {
		t.Fatalf("dashboard lacks manage link: %s", w.Body)
	}
	if w := do(t, srv, request{method: "GET", path: cohortPath, cookie: cookie}); w.Code != http.StatusOK {
		t.Fatalf("cohort page: %d", w.Code)
	}
	if w := do(t, srv, request{method: "GET", path: "/cohorts/" + strconv.FormatInt(other.ID, 10), cookie: cookie}); w.Code != http.StatusForbidden {
		t.Fatalf("other cohort: %d", w.Code)
	}

	mustUser(t, store, "root@example.com", true)
	cookie, csrf = login(t, srv, store, "root@example.com")

	// Create a brand-new student account via a normal form post.
	w = do(t, srv, request{method: "POST", path: cohortPath + "/members", cookie: cookie, form: url.Values{
		"csrf": {csrf}, "email": {"new@example.com"}, "name": {"Newbie"}, "role": {"student"}}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != cohortPath {
		t.Fatalf("add new member: %d %s", w.Code, w.Body)
	}
	// Add an existing user (already in another cohort) via HTMX; their password is untouched.
	w = do(t, srv, request{method: "POST", path: cohortPath + "/members", cookie: cookie, htmx: true,
		header: map[string]string{"X-CSRF-Token": csrf}, form: url.Values{
			"email": {"ada@example.com"}, "password": {"hijacked1"}, "role": {"student"}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ada@example.com") || !strings.Contains(w.Body.String(), "new@example.com") {
		t.Fatalf("htmx add existing: %d %s", w.Code, w.Body)
	}
	if _, err := store.Authenticate("ada@example.com", "password123"); err != nil {
		t.Fatal("roster management must not change an existing user's password")
	}
	ms, _ := store.Memberships(existing.ID)
	if len(ms) != 2 {
		t.Fatalf("ada should be in two cohorts, got %v", ms)
	}

	// Invalid input.
	w = do(t, srv, request{method: "POST", path: cohortPath + "/members", cookie: cookie, form: url.Values{
		"csrf": {csrf}, "email": {"ghost@example.com"}, "role": {"student"}}})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "no account exists") {
		t.Fatalf("missing account details: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "POST", path: cohortPath + "/members", cookie: cookie, htmx: true,
		header: map[string]string{"X-CSRF-Token": csrf}, form: url.Values{"email": {"ada@example.com"}, "role": {"owner"}}})
	if w.Code != http.StatusUnprocessableEntity || w.Header().Get("HX-Retarget") != "#form-error" {
		t.Fatalf("bad role: %d", w.Code)
	}

	// New people remain invited until they accept a single-use email token.
	newUser, err := store.UserByEmail("new@example.com")
	if err != nil || newUser.Status != "invited" || newUser.PasswordHash != "" {
		t.Fatalf("new member account = %+v, %v; want invited with no password", newUser, err)
	}
	var queued int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM email_outbox WHERE user_id = ? AND template = 'invite'`, newUser.ID).Scan(&queued); err != nil || queued != 1 {
		t.Fatalf("invite outbox rows = %d, %v; want one", queued, err)
	}
	token, err := store.createEmailToken(newUser.ID, "invite", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	w = do(t, srv, request{method: "POST", path: "/set-password", form: url.Values{
		"token": {token}, "password": {"password123"}, "confirm_password": {"password123"}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("accept invite: %d %s", w.Code, w.Body)
	}
	// The new student can sign in and sees the cohort, but cannot manage it.
	stuCookie, stuCSRF := login(t, srv, store, "new@example.com")
	_ = stuCSRF
	w = do(t, srv, request{method: "GET", path: "/", cookie: stuCookie})
	if !strings.Contains(w.Body.String(), "Java 2026") || strings.Contains(w.Body.String(), `href="`+cohortPath+`"`) {
		t.Fatalf("student dashboard: %s", w.Body)
	}
	if w := do(t, srv, request{method: "GET", path: cohortPath, cookie: stuCookie}); w.Code != http.StatusForbidden {
		t.Fatalf("student managing cohort: %d", w.Code)
	}

	// Remove a member (HTMX and normal).
	w = do(t, srv, request{method: "POST", path: cohortPath + "/members/" + strconv.FormatInt(existing.ID, 10) + "/remove",
		cookie: cookie, htmx: true, header: map[string]string{"X-CSRF-Token": csrf}})
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "ada@example.com") {
		t.Fatalf("htmx remove: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "POST", path: cohortPath + "/members/" + strconv.FormatInt(newUser.ID, 10) + "/remove",
		cookie: cookie, form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("remove: %d", w.Code)
	}
	if _, err := store.MemberRole(java.ID, newUser.ID); err != ErrNotFound {
		t.Fatal("member not removed")
	}
	w = do(t, srv, request{method: "POST", path: cohortPath + "/members/99999/remove", cookie: cookie, form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusNotFound {
		t.Fatalf("remove missing member: %d", w.Code)
	}
}

func TestChangePassword(t *testing.T) {
	srv, store, _ := newTestServer(t)
	u := mustUser(t, store, "ada@example.com", false)
	cookie, csrf := login(t, srv, store, "ada@example.com")
	otherSession, _, err := store.CreateSession(u.ID, sessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	client, _, err := store.CreateClient("Portal", "https://portal.example/callback", true)
	if err != nil {
		t.Fatal(err)
	}
	access, err := store.IssueToken(Token{Kind: "access", ClientID: client.ID, UserID: u.ID, ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	refresh, err := store.IssueToken(Token{Kind: "refresh", ClientID: client.ID, UserID: u.ID, ExpiresAt: time.Now().Add(24 * time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	code, err := store.CreateAuthCode(AuthCode{ClientID: client.ID, UserID: u.ID, ExpiresAt: time.Now().Add(authCodeTTL).Unix()})
	if err != nil {
		t.Fatal(err)
	}

	w := do(t, srv, request{method: "POST", path: "/account/password", cookie: cookie, htmx: true,
		header: map[string]string{"X-CSRF-Token": csrf}, form: url.Values{"current_password": {"nope"}, "new_password": {"newpassword1"}}})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "incorrect") {
		t.Fatalf("wrong current password: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "POST", path: "/account/password", cookie: cookie,
		form: url.Values{"csrf": {csrf}, "current_password": {"password123"}, "new_password": {"newpassword1"}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Password changed.") {
		t.Fatalf("change password: %d %s", w.Code, w.Body)
	}
	if _, err := store.Authenticate("ada@example.com", "newpassword1"); err != nil {
		t.Fatal("new password not stored")
	}
	if _, err := store.SessionByToken(cookie); err != ErrNotFound {
		t.Fatalf("old session survived password change: %v", err)
	}
	if _, err := store.SessionByToken(otherSession); err != ErrNotFound {
		t.Fatalf("other session survived password change: %v", err)
	}
	if _, err := store.LookupToken(access, "access"); err != ErrNotFound {
		t.Fatalf("access token survived password change: %v", err)
	}
	if _, err := store.LookupToken(refresh, "refresh"); err != ErrNotFound {
		t.Fatalf("refresh token survived password change: %v", err)
	}
	if _, err := store.ConsumeAuthCode(code); err != ErrNotFound {
		t.Fatalf("authorization code survived password change: %v", err)
	}
	var newCookie string
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie {
			newCookie = c.Value
		}
	}
	if newCookie == "" || newCookie == cookie {
		t.Fatal("password change did not rotate the current session cookie")
	}
	newSession, err := store.SessionByToken(newCookie)
	if err != nil {
		t.Fatalf("rotated session is invalid: %v", err)
	}
	if newSession.CSRF != csrf {
		t.Fatal("session rotation unexpectedly changed the CSRF token")
	}
	if w := do(t, srv, request{method: "GET", path: "/", cookie: newCookie}); w.Code != http.StatusOK {
		t.Fatalf("rotated session cannot access dashboard: %d", w.Code)
	}
}

func TestDataAndSigningKeyPersistAcrossRestart(t *testing.T) {
	srv, store, path := newTestServer(t)
	mustUser(t, store, "ada@example.com", false)
	kid := srv.kid
	store.Close()

	store2, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store2.Close()
	srv2, err := NewServer(store2, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	if srv2.kid != kid {
		t.Fatalf("signing key changed across restart: %s != %s", srv2.kid, kid)
	}
	if _, err := store2.Authenticate("ada@example.com", "password123"); err != nil {
		t.Fatalf("user not persisted: %v", err)
	}
}

func TestBootstrapSuperAdmin(t *testing.T) {
	_, store, _ := newTestServer(t)
	created, err := bootstrapSuperAdmin(store, "root@example.com", "", "password123")
	if err != nil || !created {
		t.Fatalf("bootstrap: %v %v", created, err)
	}
	created, err = bootstrapSuperAdmin(store, "other@example.com", "", "password123")
	if err != nil || created {
		t.Fatalf("second bootstrap should be a no-op: %v %v", created, err)
	}
	if _, err := bootstrapSuperAdmin(newStoreOnly(t), "root@example.com", "", "short"); err == nil {
		t.Fatal("expected weak password to be rejected")
	}
}

func newStoreOnly(t *testing.T) *Store {
	_, store, _ := newTestServer(t)
	return store
}

func TestCrossSiteLoginIsRejected(t *testing.T) {
	srv, store, _ := newTestServer(t)
	mustUser(t, store, "ada@example.com", false)
	form := url.Values{"email": {"ada@example.com"}, "password": {"password123"}}
	w := do(t, srv, request{method: "POST", path: "/login", form: form, header: map[string]string{"Sec-Fetch-Site": "cross-site"}})
	if w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
		t.Fatalf("cross-site login: %d cookies=%v", w.Code, w.Result().Cookies())
	}
	w = do(t, srv, request{method: "POST", path: "/login", form: form, header: map[string]string{"Sec-Fetch-Site": "same-origin"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("same-origin login: %d", w.Code)
	}
	// OAuth endpoints stay reachable from other origins.
	w = do(t, srv, request{method: "POST", path: "/token", form: url.Values{"grant_type": {"client_credentials"}},
		header: map[string]string{"Sec-Fetch-Site": "cross-site"}})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("cross-site token request: %d", w.Code)
	}
}

func TestHTMXErrorsAreRetargeted(t *testing.T) {
	srv, store, _ := newTestServer(t)
	org, _ := store.CreateOrg("codehavn", "CodeHavn")
	cohort, _ := store.CreateCohort(org.ID, "java-2026", "Java 2026")
	mustUser(t, store, "root@example.com", true)
	cookie, csrf := login(t, srv, store, "root@example.com")
	path := "/cohorts/" + strconv.FormatInt(cohort.ID, 10) + "/members/999/remove"

	w := do(t, srv, request{method: "POST", path: path, cookie: cookie, htmx: true, header: map[string]string{"X-CSRF-Token": csrf}})
	if w.Code != http.StatusNotFound || w.Header().Get("HX-Retarget") != "#form-error" {
		t.Fatalf("htmx 404: %d %q", w.Code, w.Header().Get("HX-Retarget"))
	}
	w = do(t, srv, request{method: "POST", path: path, cookie: cookie, htmx: true, header: map[string]string{"X-CSRF-Token": "bad"}})
	if w.Code != http.StatusForbidden || w.Header().Get("HX-Retarget") != "#form-error" || !strings.Contains(w.Body.String(), "CSRF") {
		t.Fatalf("htmx csrf: %d %q %s", w.Code, w.Header().Get("HX-Retarget"), w.Body)
	}
	// The page config must let htmx swap these error responses.
	w = do(t, srv, request{method: "GET", path: "/", cookie: cookie})
	if !strings.Contains(w.Body.String(), `{&#34;code&#34;:&#34;[45]..&#34;,&#34;swap&#34;:true`) && !strings.Contains(w.Body.String(), `{"code":"[45]..","swap":true`) {
		t.Fatalf("htmx-config does not swap 4xx/5xx errors")
	}
}

func TestFullPagesHaveSingleFormErrorRegion(t *testing.T) {
	srv, store, _ := newTestServer(t)
	mustUser(t, store, "root@example.com", true)
	cookie, csrf := login(t, srv, store, "root@example.com")
	w := do(t, srv, request{method: "POST", path: "/admin/orgs", cookie: cookie, htmx: true,
		form: url.Values{"csrf": {csrf}, "slug": {"codehavn"}, "name": {"CodeHavn"}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `hx-swap-oob="true"`) {
		t.Fatalf("htmx fragment: %d %s", w.Code, w.Body)
	}
	w = do(t, srv, request{method: "GET", path: "/admin/orgs", cookie: cookie})
	if n := strings.Count(w.Body.String(), `id="form-error"`); n != 1 {
		t.Fatalf("full page has %d form-error regions", n)
	}
}
