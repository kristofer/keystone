package main

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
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

	invited, err := store.createInvitedUser("expired-invite@example.com", "Expired")
	if err != nil {
		t.Fatal(err)
	}
	expired, err := store.createEmailToken(invited.ID, "invite", time.Minute)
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

func TestEmailFormsHandleHTMXAndInvalidInput(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user, err := store.createInvitedUser("htmx-invite@example.com", "HTMX")
	if err != nil {
		t.Fatal(err)
	}
	w := do(t, srv, request{method: http.MethodPost, path: "/forgot-password", htmx: true,
		form: url.Values{"email": {"not-an-email"}}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "If an account exists") {
		t.Fatalf("HTMX forgot response: %d %s", w.Code, w.Body)
	}
	token, err := store.createEmailToken(user.ID, "invite", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	w = do(t, srv, request{method: http.MethodPost, path: "/set-password", htmx: true,
		form: url.Values{"token": {token}, "password": {"long-password"}, "confirm_password": {"mismatch"}}})
	if w.Code != http.StatusUnprocessableEntity || w.Header().Get("HX-Retarget") != "#form-error" {
		t.Fatalf("HTMX password mismatch: %d %s", w.Code, w.Body)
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
	if err != nil || updated.Status != "active" || updated.EmailVerifiedAt == nil ||
		!checkPassword(updated.PasswordHash, "long-password") {
		t.Fatalf("updated user = %+v, %v", updated, err)
	}
	if _, err := store.consumeEmailToken(raw, "invite"); err != ErrNotFound {
		t.Fatalf("used invite token was reusable: %v", err)
	}
}

func TestSetPasswordInvalidatesOutstandingEmailTokens(t *testing.T) {
	_, store, _ := newTestServer(t)
	user := mustUser(t, store, "reset-token@example.com", false)
	reset, err := store.createEmailToken(user.ID, "reset", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	session, _, err := store.CreateSession(user.ID, sessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetPassword(user.ID, "another-password", session); err != nil {
		t.Fatal(err)
	}
	if _, err := store.peekEmailToken(reset, "reset"); err != ErrNotFound {
		t.Fatalf("reset token survived password change: %v", err)
	}

	invited, err := store.createInvitedUser("old-address@example.com", "Invited")
	if err != nil {
		t.Fatal(err)
	}
	invite, err := store.createEmailToken(invited.ID, "invite", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	admin := mustUser(t, store, "email-admin@example.com", true)
	if err := store.updateManagedUser(admin.ID, invited.ID, "new-address@example.com", invited.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := store.peekEmailToken(invite, "invite"); err != ErrNotFound {
		t.Fatalf("invite token survived email change: %v", err)
	}
	updated, err := store.UserByID(invited.ID)
	if err != nil || updated.EmailVerifiedAt != nil {
		t.Fatalf("email change verification state: %+v, %v", updated, err)
	}
}

func TestFailedOutboxDeliveryNeverPersistsBearerLink(t *testing.T) {
	_, store, _ := newTestServer(t)
	user, err := store.createInvitedUser("outbox@example.com", "Outbox")
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.queueEmail(user.ID, user.Email, "invite", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.deliverOutbox(id, smtpConfig{}, testIssuer); err == nil {
		t.Fatal("delivery without SMTP config succeeded")
	}
	var payload, status string
	if err := store.db.QueryRow(`SELECT payload, status FROM email_outbox WHERE id = ?`, id).Scan(&payload, &status); err != nil {
		t.Fatal(err)
	}
	if payload != "" || status != "failed" {
		t.Fatalf("failed invite payload/status = %q/%q; want empty/failed", payload, status)
	}
	var activeTokens int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM email_tokens WHERE user_id = ? AND used_at IS NULL`, user.ID).Scan(&activeTokens); err != nil {
		t.Fatal(err)
	}
	if activeTokens != 0 {
		t.Fatalf("failed delivery left %d usable invite tokens", activeTokens)
	}
}

func TestLoginSessionUsesSevenDayLifetime(t *testing.T) {
	_, store, _ := newTestServer(t)
	user := mustUser(t, store, "seven-days@example.com", false)
	raw, _, err := store.CreateLoginSession(user, sessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	var expires int64
	if err := store.db.QueryRow(`SELECT expires_at FROM sessions WHERE token_hash = ?`, hashToken(raw)).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	if delta := expires - time.Now().Unix(); delta < int64((sessionTTL-time.Second).Seconds()) || delta > int64(sessionTTL.Seconds()) {
		t.Fatalf("session has %d seconds remaining, want about %d", delta, int64(sessionTTL.Seconds()))
	}
}

func TestEmailVerifiedClaimUsesVerificationTimestamp(t *testing.T) {
	srv, store, _ := newTestServer(t)
	user := mustUser(t, store, "legacy-verified@example.com", false)
	claims, err := srv.userClaims(user, "openid email")
	if err != nil || claims["email_verified"] != false {
		t.Fatalf("legacy email claim = %v, %v; want false", claims, err)
	}
	if _, err := store.db.Exec(`UPDATE users SET email_verified_at = ? WHERE id = ?`, time.Now().Unix(), user.ID); err != nil {
		t.Fatal(err)
	}
	user, err = store.UserByID(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	claims, err = srv.userClaims(user, "openid email")
	if err != nil || claims["email_verified"] != true {
		t.Fatalf("verified email claim = %v, %v; want true", claims, err)
	}
}

func TestTemporaryPasswordRevokesSessionsAndBlocksOtherRoutes(t *testing.T) {
	srv, store, _ := newTestServer(t)
	admin := mustUser(t, store, "temp-admin@example.com", true)
	target := mustUser(t, store, "temp-target@example.com", false)
	adminCookie, adminCSRF := login(t, srv, store, admin.Email)
	oldCookie, _ := login(t, srv, store, target.Email)

	w := do(t, srv, request{method: http.MethodPost, path: "/admin/users/" + strconv.FormatInt(target.ID, 10) + "/temporary-password",
		cookie: adminCookie, form: url.Values{"csrf": {adminCSRF}}})
	if w.Code != http.StatusOK {
		t.Fatalf("set temporary password: %d %s", w.Code, w.Body)
	}
	match := regexp.MustCompile(`Temporary password \(shown once\): <code>([^<]+)</code>`).FindStringSubmatch(w.Body.String())
	if len(match) != 2 {
		t.Fatalf("temporary password not shown once: %s", w.Body)
	}
	if _, err := store.SessionByToken(oldCookie); err != ErrNotFound {
		t.Fatalf("old session survived temporary password reset: %v", err)
	}
	w = do(t, srv, request{method: http.MethodPost, path: "/login",
		form: url.Values{"email": {target.Email}, "password": {match[1]}}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/account/password" {
		t.Fatalf("temporary login: %d %q", w.Code, w.Header().Get("Location"))
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie {
			oldCookie = c.Value
		}
	}
	w = do(t, srv, request{method: http.MethodGet, path: "/admin/users", cookie: oldCookie})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/account/password" {
		t.Fatalf("forced-change admin route: %d %q", w.Code, w.Header().Get("Location"))
	}

	client, _, err := store.CreateClient("Temp Client", "https://app.example/callback", true)
	if err != nil {
		t.Fatal(err)
	}
	w = do(t, srv, request{method: http.MethodGet, path: "/authorize?client_id=" + client.ID +
		"&redirect_uri=https%3A%2F%2Fapp.example%2Fcallback&response_type=code&scope=openid", cookie: oldCookie})
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/account/password" {
		t.Fatalf("forced-change authorization: %d %q", w.Code, w.Header().Get("Location"))
	}
}
