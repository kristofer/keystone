package main

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// Test GitHub identities let mock people use apps without a real GitHub
// account. KEYSTONE_FAKE_GH=on with KEYSTONE_FAKE_GH_PATTERN=<prefix> makes
// logins <prefix><n> (n = 1, 2, …, no leading zero) stored with github_id -n
// count as connected. Real GitHub IDs are positive, so the two never collide.
// With the flag off, test identities count as not connected (a kill switch).

// ErrTestGitHubLogin: a real GitHub account's login is in the test namespace.
var ErrTestGitHubLogin = errors.New("GitHub login reserved for test accounts")

const testGitHubLoginMessage = "This GitHub login is reserved for test accounts on this Keystone. Use a different GitHub account."

// testGitHub is the test-identity configuration; the zero value is off.
type testGitHub struct {
	prefix string
}

func (c testGitHub) enabled() bool { return c.prefix != "" }

// Prefix is the configured prefix, or "" when test identities are off.
func (c testGitHub) Prefix() string { return c.prefix }

// testGitHubFromEnv reads KEYSTONE_FAKE_GH and KEYSTONE_FAKE_GH_PATTERN.
func testGitHubFromEnv(getenv func(string) string) (testGitHub, error) {
	switch strings.ToLower(strings.TrimSpace(getenv("KEYSTONE_FAKE_GH"))) {
	case "", "off", "false", "0":
		return testGitHub{}, nil
	case "on", "true", "1":
	default:
		return testGitHub{}, fmt.Errorf("KEYSTONE_FAKE_GH must be on or off, not %q", getenv("KEYSTONE_FAKE_GH"))
	}
	prefix := strings.TrimSpace(getenv("KEYSTONE_FAKE_GH_PATTERN"))
	if len(prefix) < 4 || len(prefix) > 30 || !validGitHubLogin(prefix+"1") {
		return testGitHub{}, fmt.Errorf("KEYSTONE_FAKE_GH_PATTERN must be 4-30 letters, digits or hyphens (not leading), such as twaifake; got %q", prefix)
	}
	return testGitHub{prefix: prefix}, nil
}

// number returns n for a login <prefix><n>, matched case-insensitively.
func (c testGitHub) number(login string) (int64, bool) {
	if !c.enabled() || len(login) <= len(c.prefix) || !strings.EqualFold(login[:len(c.prefix)], c.prefix) {
		return 0, false
	}
	digits := login[len(c.prefix):]
	if digits[0] < '1' || digits[0] > '9' {
		return 0, false
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || len(digits) > 9 {
		return 0, false
	}
	return n, true
}

// connected reports whether a person's GitHub fields count as a connected
// account: a real one (positive ID), or a test identity while enabled.
func (c testGitHub) connected(login string, id *int64) bool {
	if login == "" || id == nil {
		return false
	}
	if *id > 0 {
		return true
	}
	n, ok := c.number(login)
	return ok && n == -*id
}

// incompleteSQL is a WHERE condition (and its args) matching people whose
// GitHub doesn't count as connected; it mirrors connected.
func (c testGitHub) incompleteSQL(alias string) (string, []any) {
	cond := "(" + alias + ".github = '' OR " + alias + ".github_id IS NULL OR " + alias + ".github_id = 0"
	if !c.enabled() {
		return cond + " OR " + alias + ".github_id < 0)", nil
	}
	return cond + " OR (" + alias + ".github_id < 0 AND lower(" + alias + ".github) != lower(?) || CAST(-" + alias + ".github_id AS TEXT)))",
		[]any{c.prefix}
}

// TestGitHub reports whether u holds a test identity (a negative GitHub ID),
// whether or not test identities are currently enabled.
func (u User) TestGitHub() bool { return u.GitHubID != nil && *u.GitHubID < 0 }

// login returns the stored login for test identity n.
func (c testGitHub) login(n int64) string { return c.prefix + strconv.FormatInt(n, 10) }

// assignTestGitHub gives userID a test identity: raw names one (<prefix><n>),
// or is empty for the next number after the highest in use. It returns the
// login assigned.
func (s *Store) assignTestGitHub(actorID, userID int64, raw string) (string, error) {
	if !s.testGitHub.enabled() {
		return "", invalid("Test GitHub identities are off (KEYSTONE_FAKE_GH).")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	login, err := s.assignTestGitHubTx(tx, actorID, userID, raw)
	if err != nil {
		return "", err
	}
	return login, tx.Commit()
}

// assignTestGitHubTx is assignTestGitHub inside the caller's transaction.
func (s *Store) assignTestGitHubTx(tx *sql.Tx, actorID, userID int64, raw string) (string, error) {
	if !s.testGitHub.enabled() {
		return "", invalid("Test GitHub identities are off (KEYSTONE_FAKE_GH).")
	}
	var github string
	var githubID *int64
	if err := tx.QueryRow(`SELECT github, github_id FROM users WHERE id = ?`, userID).Scan(&github, &githubID); err != nil {
		return "", notFound(err)
	}
	if github != "" || githubID != nil {
		return "", invalid("This person already has a GitHub account (%s). Remove it first.", github)
	}
	var n int64
	if raw = strings.TrimSpace(raw); raw == "" || strings.EqualFold(raw, "auto") {
		if err := tx.QueryRow(`SELECT COALESCE(MAX(-github_id), 0) + 1 FROM users WHERE github_id < 0`).Scan(&n); err != nil {
			return "", err
		}
	} else {
		var ok bool
		if n, ok = s.testGitHub.number(raw); !ok {
			return "", invalid("Test identities look like %s1, %s2, … (no leading zero).", s.testGitHub.prefix, s.testGitHub.prefix)
		}
	}
	login := s.testGitHub.login(n)
	_, err := tx.Exec(`UPDATE users SET github = ?, github_id = ?, github_epoch = github_epoch + 1 WHERE id = ?`, login, -n, userID)
	if isUnique(err) {
		return "", invalid("%s is already in use.", login)
	}
	if err != nil {
		return "", err
	}
	for _, table := range []string{"tokens", "auth_codes"} {
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE user_id = ?`, userID); err != nil {
			return "", err
		}
	}
	if err := recordAuditWithDetail(tx, &actorID, "github_test_identity_assigned", "user", strconv.FormatInt(userID, 10), login); err != nil {
		return "", err
	}
	return login, nil
}

// createMockMemberWithAudit creates a mock person from a CSV row and adds them
// to the cohort. With a password they are active at once (no invite email);
// without one they are invited as usual. A github value assigns a test identity.
func (s *Store) createMockMemberWithAudit(actor int64, row csvImportRow, cohortID int64, cohortName string) (User, error) {
	email, err := normalizeEmail(row.Email)
	if err != nil {
		return User{}, err
	}
	name, err := validName(row.Name)
	if err != nil {
		return User{}, err
	}
	if err := validRole(row.Role); err != nil {
		return User{}, err
	}
	hash, status, action := "", "invited", "user_invited"
	if row.Password != "" {
		if hash, err = hashPassword(row.Password); err != nil {
			return User{}, err
		}
		status, action = "active", "user_created"
	}
	tx, err := s.db.Begin()
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	at := s.now().Unix()
	res, err := tx.Exec(`INSERT INTO users (email, name, password_hash, super_admin, created_at, status, login_history_known)
		VALUES (?, ?, ?, 0, ?, ?, 1)`, email, name, hash, at, status)
	if isUnique(err) {
		return User{}, ErrConflict
	}
	if err != nil {
		return User{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return User{}, err
	}
	u := User{ID: id, Email: email, Name: name, Status: status, LoginHistoryKnown: true}
	if err := recordAuditWithDetailAt(tx, &actor, action, "user", strconv.FormatInt(id, 10), name+" <"+email+">", at); err != nil {
		return User{}, err
	}
	if _, _, err := setMemberTx(tx, cohortID, id, row.Role); err != nil {
		return User{}, err
	}
	if err := recordAuditWithDetailAt(tx, &actor, "cohort_member_added", "cohort_member",
		strconv.FormatInt(cohortID, 10)+":"+strconv.FormatInt(id, 10), name+" <"+email+"> added to "+cohortName+" as "+row.Role, at); err != nil {
		return User{}, err
	}
	if row.GitHub != "" {
		if u.GitHub, err = s.assignTestGitHubTx(tx, actor, id, row.GitHub); err != nil {
			return User{}, err
		}
	}
	if status == "invited" {
		if u.outboxID, err = queueEmailTx(tx, s.now(), id, email, "invite", "", "", ""); err != nil {
			return User{}, err
		}
	}
	return u, tx.Commit()
}

func (s *Server) handleAssignTestGitHub(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "User not found.")
		return
	}
	_, err := s.store.assignTestGitHub(actor.ID, id, r.PostFormValue("login"))
	s.managedUserResult(w, r, actor, sess, id, err)
}
