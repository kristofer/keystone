package main

import (
	"errors"
	"fmt"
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
