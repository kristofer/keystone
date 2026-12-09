package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"testing"
)

type directoryFixture struct {
	srv     *Server
	store   *Store
	root    User
	student User
	ta      User
	cohort  Cohort
	token   string // directory.read service token
}

func newDirectoryFixture(t *testing.T) directoryFixture {
	t.Helper()
	srv, store, _ := newTestServer(t)
	root := mustUser(t, store, "root@example.com", true)
	student := mustUser(t, store, "sam@example.com", false)
	ta := mustUser(t, store, "tia@example.com", false)
	org, err := store.CreateOrgWithAudit(root.ID, "zcw", "Zip Code Wilmington")
	if err != nil {
		t.Fatal(err)
	}
	cohort, err := store.CreateCohortWithAudit(root.ID, org.ID, "java-2026", "Java 2026")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetMemberWithAudit(root.ID, cohort.ID, student.ID, "student", ""); err != nil {
		t.Fatal(err)
	}
	if err := store.SetMemberWithAudit(root.ID, cohort.ID, ta.ID, "admin", ""); err != nil {
		t.Fatal(err)
	}
	horizon, secret, err := store.CreateClient("Horizon", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.setAppAPIScopes(root.ID, horizon.ID, []string{"directory.read"}); err != nil {
		t.Fatal(err)
	}
	code, body := serviceToken(t, srv, horizon.ID, secret, "directory.read")
	if code != http.StatusOK {
		t.Fatalf("directory token: %d %v", code, body)
	}
	return directoryFixture{srv: srv, store: store, root: root, student: student, ta: ta,
		cohort: cohort, token: body["access_token"].(string)}
}

func apiGet(t *testing.T, srv *Server, path, token string, dst any) int {
	t.Helper()
	header := map[string]string{}
	if token != "" {
		header["Authorization"] = "Bearer " + token
	}
	w := do(t, srv, request{method: http.MethodGet, path: path, header: header})
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("%s: content type %q: %s", path, ct, w.Body)
	}
	if dst != nil && w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), dst); err != nil {
			t.Fatalf("%s: decode: %v: %s", path, err, w.Body)
		}
	}
	return w.Code
}

type dirPerson struct {
	Sub           string   `json:"sub"`
	Name          string   `json:"name"`
	Email         string   `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	GitHub        string   `json:"github"`
	Status        string   `json:"status"`
	SuperAdmin    bool     `json:"super_admin"`
	OrgAdminOf    []string `json:"org_admin_of"`
}

type dirMember struct {
	dirPerson
	Role string `json:"role"`
}

type dirCohort struct {
	Key      string `json:"key"`
	Org      string `json:"org"`
	Cohort   string `json:"cohort"`
	Name     string `json:"name"`
	Archived bool   `json:"archived"`
}

type dirChange struct {
	Cursor string     `json:"cursor"`
	At     int64      `json:"at"`
	Action string     `json:"action"`
	Type   string     `json:"type"`
	Sub    string     `json:"sub"`
	Cohort string     `json:"cohort"`
	Person *dirPerson `json:"person"`
	Member *dirMember `json:"member"`
	Group  *dirCohort `json:"cohort_state"`
}

func TestDirectoryAPIAuth(t *testing.T) {
	f := newDirectoryFixture(t)
	path := "/api/v1/cohorts"

	if code := apiGet(t, f.srv, path, "", nil); code != http.StatusUnauthorized {
		t.Fatalf("missing token: %d", code)
	}
	if code := apiGet(t, f.srv, path, "not-a-token", nil); code != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", code)
	}

	// A service token for another API, or without the scope, is refused.
	other, secret, err := f.store.CreateClient("Scaena", testRedirect, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.setAppAPIScopes(f.root.ID, other.ID, []string{"horizon.board.write"}); err != nil {
		t.Fatal(err)
	}
	_, body := serviceToken(t, f.srv, other.ID, secret, "horizon.board.write")
	if code := apiGet(t, f.srv, path, body["access_token"].(string), nil); code != http.StatusForbidden {
		t.Fatalf("wrong-audience token: %d", code)
	}
	_, body = serviceToken(t, f.srv, other.ID, secret, "")
	if code := apiGet(t, f.srv, path, body["access_token"].(string), nil); code != http.StatusForbidden {
		t.Fatalf("unscoped token: %d", code)
	}

	// A user's access token is not a service token.
	userToken, err := f.store.IssueToken(Token{Kind: "access", ClientID: other.ID, UserID: f.student.ID,
		Scope: "openid", IssuedAt: f.store.now().Unix(), ExpiresAt: f.store.now().Unix() + 3600})
	if err != nil {
		t.Fatal(err)
	}
	if code := apiGet(t, f.srv, path, userToken, nil); code != http.StatusForbidden {
		t.Fatalf("user token: %d", code)
	}

	if code := apiGet(t, f.srv, path, f.token, nil); code != http.StatusOK {
		t.Fatalf("valid token: %d", code)
	}

	// Disabling the calling app stops its token working.
	var horizonID string
	if err := f.store.db.QueryRow(`SELECT id FROM clients WHERE name = 'Horizon'`).Scan(&horizonID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.db.Exec(`UPDATE clients SET disabled_at = 1 WHERE id = ?`, horizonID); err != nil {
		t.Fatal(err)
	}
	if code := apiGet(t, f.srv, path, f.token, nil); code != http.StatusUnauthorized {
		t.Fatalf("disabled app token: %d", code)
	}
}

func TestDirectoryAPICohortsAndMembers(t *testing.T) {
	f := newDirectoryFixture(t)
	if _, err := f.store.db.Exec(`UPDATE users SET github = 'samcodes', email_verified_at = 1 WHERE id = ?`, f.student.ID); err != nil {
		t.Fatal(err)
	}

	var cohorts struct {
		Cohorts []dirCohort `json:"cohorts"`
		Cursor  string      `json:"cursor"`
	}
	if code := apiGet(t, f.srv, "/api/v1/cohorts", f.token, &cohorts); code != http.StatusOK {
		t.Fatalf("cohorts: %d", code)
	}
	if len(cohorts.Cohorts) != 1 || cohorts.Cursor == "" {
		t.Fatalf("cohorts = %+v", cohorts)
	}
	c := cohorts.Cohorts[0]
	if c.Key != "zcw/java-2026" || c.Org != "zcw" || c.Cohort != "java-2026" || c.Name != "Java 2026" || c.Archived {
		t.Fatalf("cohort = %+v", c)
	}

	var members struct {
		Cohort  dirCohort   `json:"cohort"`
		Members []dirMember `json:"members"`
		Cursor  string      `json:"cursor"`
	}
	if code := apiGet(t, f.srv, "/api/v1/cohorts/zcw/java-2026/members", f.token, &members); code != http.StatusOK {
		t.Fatalf("members: %d", code)
	}
	if members.Cohort.Key != "zcw/java-2026" || len(members.Members) != 2 || members.Cursor == "" {
		t.Fatalf("members = %+v", members)
	}
	bySub := map[string]dirMember{}
	for _, m := range members.Members {
		bySub[m.Sub] = m
	}
	sam := bySub[strconv.FormatInt(f.student.ID, 10)]
	if sam.Email != "sam@example.com" || sam.Role != "student" || sam.GitHub != "samcodes" ||
		!sam.EmailVerified || sam.Status != "active" {
		t.Fatalf("student member = %+v", sam)
	}
	if bySub[strconv.FormatInt(f.ta.ID, 10)].Role != "admin" {
		t.Fatalf("ta member = %+v", bySub[strconv.FormatInt(f.ta.ID, 10)])
	}

	if code := apiGet(t, f.srv, "/api/v1/cohorts/zcw/nope/members", f.token, nil); code != http.StatusNotFound {
		t.Fatalf("unknown cohort: %d", code)
	}
	if code := apiGet(t, f.srv, "/api/v1/cohorts/nope/java-2026/members", f.token, nil); code != http.StatusNotFound {
		t.Fatalf("unknown org: %d", code)
	}
}

func TestDirectoryAPIChangeFeed(t *testing.T) {
	f := newDirectoryFixture(t)

	// Start from the cursor a full sync returns, then make changes.
	var cohorts struct {
		Cursor string `json:"cursor"`
	}
	apiGet(t, f.srv, "/api/v1/cohorts", f.token, &cohorts)
	start := cohorts.Cursor

	newcomer := mustUser(t, f.store, "nia@example.com", false)
	if err := f.store.SetMemberWithAudit(f.root.ID, f.cohort.ID, newcomer.ID, "student", ""); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetMemberWithAudit(f.root.ID, f.cohort.ID, f.student.ID, "admin", ""); err != nil {
		t.Fatal(err)
	}
	if err := f.store.RemoveMemberWithAudit(f.root.ID, f.cohort.ID, f.ta.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.store.setUserDisabled(f.root.ID, newcomer.ID, true); err != nil {
		t.Fatal(err)
	}
	archived := true
	if err := f.srv.updateCohort(f.cohort.ID, f.root.ID, "", &archived); err != nil {
		t.Fatal(err)
	}
	if err := f.store.deleteManagedUser(f.root.ID, f.student.ID); err != nil {
		t.Fatal(err)
	}

	var feed struct {
		Changes []dirChange `json:"changes"`
		Next    string      `json:"next"`
		HasMore bool        `json:"has_more"`
	}
	if code := apiGet(t, f.srv, "/api/v1/changes?after="+url.QueryEscape(start), f.token, &feed); code != http.StatusOK {
		t.Fatalf("changes: %d", code)
	}
	var actions []string
	for _, c := range feed.Changes {
		actions = append(actions, c.Action)
	}
	want := []string{"cohort_member_added", "cohort_member_role_changed", "cohort_member_removed",
		"user_disabled", "cohort_archived", "user_deleted"}
	if len(actions) < len(want) {
		t.Fatalf("actions = %v, want at least %v", actions, want)
	}
	// Ignore unrelated events (e.g. user_created) but keep the relevant ones in order.
	i := 0
	for _, a := range actions {
		if i < len(want) && a == want[i] {
			i++
		}
	}
	if i != len(want) {
		t.Fatalf("actions = %v, want in order %v", actions, want)
	}
	if feed.HasMore || feed.Next == "" {
		t.Fatalf("paging: next=%q has_more=%v", feed.Next, feed.HasMore)
	}

	byAction := map[string]dirChange{}
	for _, c := range feed.Changes {
		byAction[c.Action] = c
	}
	added := byAction["cohort_member_added"]
	if added.Type != "membership" || added.Cohort != "zcw/java-2026" || added.Sub != strconv.FormatInt(newcomer.ID, 10) ||
		added.Member == nil || added.Member.Role != "student" {
		t.Fatalf("member added change = %+v", added)
	}
	removed := byAction["cohort_member_removed"]
	if removed.Type != "membership" || removed.Member != nil || removed.Sub != strconv.FormatInt(f.ta.ID, 10) {
		t.Fatalf("member removed change = %+v", removed)
	}
	disabled := byAction["user_disabled"]
	if disabled.Type != "person" || disabled.Person == nil || disabled.Person.Status != "disabled" {
		t.Fatalf("user disabled change = %+v", disabled)
	}
	archivedChange := byAction["cohort_archived"]
	if archivedChange.Type != "cohort" || archivedChange.Group == nil || !archivedChange.Group.Archived {
		t.Fatalf("cohort archived change = %+v", archivedChange)
	}
	deleted := byAction["user_deleted"]
	if deleted.Type != "person" || deleted.Person != nil || deleted.Sub != strconv.FormatInt(f.student.ID, 10) {
		t.Fatalf("user deleted change = %+v", deleted)
	}

	// Resuming from next returns nothing new; small limits page through.
	if code := apiGet(t, f.srv, "/api/v1/changes?after="+url.QueryEscape(feed.Next), f.token, &feed); code != http.StatusOK || len(feed.Changes) != 0 {
		t.Fatalf("resume: %d %+v", code, feed)
	}
	var page struct {
		Changes []dirChange `json:"changes"`
		Next    string      `json:"next"`
		HasMore bool        `json:"has_more"`
	}
	apiGet(t, f.srv, "/api/v1/changes?limit=2&after="+url.QueryEscape(start), f.token, &page)
	if len(page.Changes) != 2 || !page.HasMore {
		t.Fatalf("limited page = %+v", page)
	}

	for _, bad := range []string{"?after=abc", "?limit=0", "?limit=5000"} {
		if code := apiGet(t, f.srv, "/api/v1/changes"+bad, f.token, nil); code != http.StatusBadRequest {
			t.Errorf("changes%s: %d, want 400", bad, code)
		}
	}
}
