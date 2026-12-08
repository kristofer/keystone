package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestEmailTokensAreHashedSingleUseAndExpire(t *testing.T) {
	_, store, _ := newTestServer(t)
	user := mustUser(t, store, "tokens@example.com", false)
	store.now = func() time.Time { return time.Unix(1000, 0) }

	raw, err := store.createEmailToken(user.ID, "reset", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := store.db.QueryRow(`SELECT token_hash FROM email_tokens WHERE user_id = ?`, user.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == raw || stored != hashToken(raw) {
		t.Fatalf("stored token = %q; want its hash", stored)
	}
	if _, err := store.consumeEmailToken(raw, "reset"); err != nil {
		t.Fatalf("consume valid token: %v", err)
	}
	if _, err := store.consumeEmailToken(raw, "reset"); err != ErrNotFound {
		t.Fatalf("second consume error = %v; want ErrNotFound", err)
	}

	expired, err := store.createEmailToken(user.ID, "invite", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	store.now = func() time.Time { return time.Unix(1061, 0) }
	if _, err := store.consumeEmailToken(expired, "invite"); err != ErrNotFound {
		t.Fatalf("expired consume error = %v; want ErrNotFound", err)
	}
}

func TestForgotPasswordHasSamePublicResponseAndQueuesMail(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "forgot@example.com", false)

	for _, email := range []string{user.Email, "unknown@example.com"} {
		w := do(t, srv, request{method: http.MethodPost, path: "/forgot-password",
			form: url.Values{"email": {email}}})
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "If an account exists") {
			t.Fatalf("forgot response for %q: %d %s", email, w.Code, w.Body)
		}
	}
	var count int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM email_outbox`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("outbox rows = %d, want one for existing account", count)
	}
}

func TestSetPasswordFromEmailTokenActivatesInvitedAccount(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user, err := store.createInvitedUser("invite@example.com", "Invite")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := store.createEmailToken(user.ID, "invite", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	w := do(t, srv, request{method: http.MethodPost, path: "/set-password",
		form: url.Values{"token": {raw}, "password": {"long-password"}, "confirm_password": {"mismatch"}}})
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched password status = %d", w.Code)
	}
	w = do(t, srv, request{method: http.MethodPost, path: "/set-password",
		form: url.Values{"token": {raw}, "password": {"long-password"}, "confirm_password": {"long-password"}}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("set password status = %d: %s", w.Code, w.Body)
	}
	updated, err := store.UserByID(user.ID)
	if err != nil || updated.Status != "active" || !checkPassword(updated.PasswordHash, "long-password") {
		t.Fatalf("updated user = %+v, %v", updated, err)
	}
	if _, err := store.consumeEmailToken(raw, "invite"); err != ErrNotFound {
		t.Fatalf("used invite token was reusable: %v", err)
	}
}

