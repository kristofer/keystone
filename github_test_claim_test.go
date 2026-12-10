package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// Apps learn that a GitHub login is a test identity, so they never call
// GitHub for it: github_test in claims and in directory person objects.
func TestGitHubTestClaimAndDirectoryField(t *testing.T) {
	f := newDirectoryFixture(t)
	f.store.testGitHub = testGitHub{prefix: "twaifake"}
	mustConnectTestGitHub(t, f.store, f.ta) // real account
	if _, err := f.store.assignTestGitHub(f.root.ID, f.student.ID, ""); err != nil {
		t.Fatal(err)
	}
	student, _ := f.store.UserByID(f.student.ID)
	ta, _ := f.store.UserByID(f.ta.ID)

	claims, err := f.srv.userClaims(student, "openid profile")
	if err != nil || claims["github"] != "twaifake1" || claims["github_test"] != true {
		t.Fatalf("test identity claims = %v %v", claims, err)
	}
	claims, _ = f.srv.userClaims(ta, "openid profile")
	if _, ok := claims["github_test"]; ok {
		t.Fatalf("real account has github_test: %v", claims)
	}
	if claims, _ := f.srv.userClaims(student, "openid email"); claims["github_test"] != nil {
		t.Fatal("github_test released without the profile scope")
	}

	var members struct {
		Members []json.RawMessage `json:"members"`
	}
	if code := apiGet(t, f.srv, "/api/v1/cohorts/zcw/java-2026/members", f.token, &members); code != http.StatusOK {
		t.Fatalf("members: %d", code)
	}
	var sawTest, sawReal bool
	for _, raw := range members.Members {
		s := string(raw)
		switch {
		case strings.Contains(s, `"sub":"`+strconv.FormatInt(f.student.ID, 10)+`"`):
			sawTest = strings.Contains(s, `"github_test":true`)
		case strings.Contains(s, `"sub":"`+strconv.FormatInt(f.ta.ID, 10)+`"`):
			sawReal = !strings.Contains(s, "github_test")
		}
	}
	if !sawTest || !sawReal {
		t.Fatalf("members github_test wrong: %s", members.Members)
	}

	var changes struct {
		Changes []json.RawMessage `json:"changes"`
	}
	apiGet(t, f.srv, "/api/v1/changes", f.token, &changes)
	last := string(changes.Changes[len(changes.Changes)-1])
	if !strings.Contains(last, `"action":"github_test_identity_assigned"`) || !strings.Contains(last, `"github_test":true`) {
		t.Fatalf("change feed: %s", last)
	}
	if !strings.Contains(do(t, f.srv, request{method: "GET", path: "/.well-known/openid-configuration"}).Body.String(), `"github_test"`) {
		t.Fatal("discovery doesn't list github_test")
	}
}
