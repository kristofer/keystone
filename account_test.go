package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAccountShowsOnlyAccessibleApps(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "person@example.com", false)
	if _, err := store.db.Exec(`UPDATE users SET github = 'example', github_id = 123 WHERE id = ?`, user.ID); err != nil {
		t.Fatal(err)
	}
	allowed, _, err := store.createApp(user.ID, "Available App", testRedirect, "https://app.example/", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.createApp(user.ID, "Other App", testRedirect, "https://other.example/", "", false); err != nil {
		t.Fatal(err)
	}
	if err := store.changeAppGrant(user.ID, allowed.ID, "user", fmt.Sprint(user.ID), true); err != nil {
		t.Fatal(err)
	}
	cookie, _ := login(t, srv, store, user.Email)
	w := do(t, srv, request{method: "GET", path: "/", cookie: cookie})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "https://app.example/") || strings.Contains(w.Body.String(), "Other App") {
		t.Fatalf("available apps: %d %s", w.Code, w.Body)
	}
}

func TestAccountSignOutEverywhere(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "person@example.com", false)
	cookie, csrf := login(t, srv, store, user.Email)
	other, _, err := store.CreateSession(user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	client, _, err := store.CreateClient("Portal", testRedirect, false)
	if err != nil {
		t.Fatal(err)
	}
	access, err := store.IssueToken(Token{Kind: "access", ClientID: client.ID, UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	refresh, err := store.IssueToken(Token{Kind: "refresh", ClientID: client.ID, UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	code, err := store.CreateAuthCode(AuthCode{ClientID: client.ID, UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	w := do(t, srv, request{method: "POST", path: "/account/logout-everywhere", cookie: cookie,
		form: url.Values{"csrf": {"invalid"}}})
	if w.Code != http.StatusForbidden {
		t.Fatalf("invalid CSRF: %d", w.Code)
	}
	w = do(t, srv, request{method: "POST", path: "/account/logout-everywhere", cookie: cookie,
		form: url.Values{"csrf": {csrf}}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("sign out: %d %s", w.Code, w.Body)
	}
	for _, token := range []string{cookie, other} {
		if _, err := store.SessionByToken(token); err == nil {
			t.Fatal("session survived sign out everywhere")
		}
	}
	if _, err := store.LookupToken(access, "access"); err != ErrNotFound {
		t.Fatalf("access token survived: %v", err)
	}
	if _, err := store.LookupToken(refresh, "refresh"); err != ErrNotFound {
		t.Fatalf("refresh token survived: %v", err)
	}
	if _, err := store.ConsumeAuthCode(code); err != ErrNotFound {
		t.Fatalf("authorization code survived: %v", err)
	}
}

func TestAccountInstructorRoster(t *testing.T) {
	srv, store, _ := newTestServer(t)
	instructor := mustUser(t, store, "teacher@example.com", false)
	student := mustUser(t, store, "learner@example.com", false)
	org, _ := store.CreateOrg("school", "School")
	cohort, _ := store.CreateCohort(org.ID, "class", "Class")
	if err := store.SetMember(cohort.ID, instructor.ID, RoleInstructor); err != nil {
		t.Fatal(err)
	}

	if err := store.SetMember(cohort.ID, student.ID, RoleStudent); err != nil {
		t.Fatal(err)
	}

	cookie, _ := login(t, srv, store, instructor.Email)
	w := do(t, srv, request{method: "GET", path: "/", cookie: cookie})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), student.Email) {
		t.Fatalf("instructor account roster: %d %s", w.Code, w.Body)
	}
	cookie, _ = login(t, srv, store, student.Email)
	w = do(t, srv, request{method: "GET", path: "/", cookie: cookie})
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), instructor.Email) {
		t.Fatalf("student must not see roster: %d %s", w.Code, w.Body)
	}
}
