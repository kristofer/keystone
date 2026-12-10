package main

import (
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	inviteTokenTTL = 7 * 24 * time.Hour
	resetTokenTTL  = time.Hour
)

type smtpConfig struct {
	Host     string
	Port     string
	User     string
	Password string
	From     string
}

func smtpConfigFromEnv() smtpConfig {
	port := os.Getenv("KEYSTONE_SMTP_PORT")
	if port == "" {
		port = "587"
	}
	return smtpConfig{
		Host: os.Getenv("KEYSTONE_SMTP_HOST"), Port: port,
		User: os.Getenv("KEYSTONE_SMTP_USER"), Password: os.Getenv("KEYSTONE_SMTP_PASSWORD"),
		From: os.Getenv("KEYSTONE_MAIL_FROM"),
	}
}

func (c smtpConfig) configured() bool {
	return c.Host != "" && (c.Port == "465" || c.Port == "587") && c.User != "" &&
		c.Password != "" && c.From != ""
}

func (c smtpConfig) send(to, message string) error {
	if !c.configured() {
		return errors.New("SMTP is not configured")
	}
	from, err := mail.ParseAddress(c.From)
	if err != nil {
		return errors.New("invalid configured From address")
	}
	recipient, err := mail.ParseAddress(to)
	if err != nil || recipient.Address != to {
		return errors.New("invalid recipient address")
	}
	addr := net.JoinHostPort(c.Host, c.Port)
	tlsConfig := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	if c.Port == "465" {
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, tlsConfig)
	} else {
		conn, err = net.DialTimeout("tcp", addr, 10*time.Second)
	}
	if err != nil {
		return err
	}
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		conn.Close()
		return err
	}
	client, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer client.Close()
	if c.Port == "587" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("SMTP server does not offer STARTTLS")
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			return err
		}
	}
	auth := smtp.PlainAuth("", c.User, c.Password, c.Host)
	if err := client.Auth(auth); err != nil {
		return err
	}
	if err := client.Mail(from.Address); err != nil {
		return err
	}
	if err := client.Rcpt(recipient.Address); err != nil {
		return err
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := writer.Write([]byte(message)); err != nil {
		writer.Close()
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return client.Quit()
}

func (s *Store) createEmailToken(userID int64, purpose string, ttl time.Duration) (string, error) {
	if purpose != "invite" && purpose != "reset" {
		return "", invalid("invalid email token purpose")
	}
	raw := randomToken()
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var status string
	if err := tx.QueryRow(`SELECT status FROM users WHERE id = ?`, userID).Scan(&status); err != nil {
		return "", notFound(err)
	}
	if (purpose == "invite" && status != "invited") || (purpose == "reset" && status != "active") {
		return "", ErrNotFound
	}
	if _, err := tx.Exec(`DELETE FROM email_tokens WHERE user_id = ? AND purpose = ? AND used_at IS NULL`, userID, purpose); err != nil {
		return "", err
	}
	_, err = tx.Exec(`INSERT INTO email_tokens (token_hash, user_id, purpose, expires_at) VALUES (?, ?, ?, ?)`,
		hashToken(raw), userID, purpose, s.now().Add(ttl).Unix())
	if err != nil {
		return "", err
	}
	return raw, tx.Commit()
}

func (s *Store) consumeEmailToken(raw, purpose string) (int64, error) {
	if purpose != "invite" && purpose != "reset" {
		return 0, ErrNotFound
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var userID int64
	err = tx.QueryRow(`SELECT email_tokens.user_id FROM email_tokens JOIN users ON users.id = email_tokens.user_id
		WHERE email_tokens.token_hash = ? AND email_tokens.purpose = ? AND email_tokens.used_at IS NULL
		AND email_tokens.expires_at > ? AND
		((email_tokens.purpose = 'invite' AND users.status = 'invited') OR
		(email_tokens.purpose = 'reset' AND users.status = 'active'))`,
		hashToken(raw), purpose, s.now().Unix()).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	res, err := tx.Exec(`UPDATE email_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
		s.now().Unix(), hashToken(raw), s.now().Unix())
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return 0, ErrNotFound
	}
	return userID, tx.Commit()
}

func (s *Store) peekEmailToken(raw, purpose string) (int64, error) {
	var userID int64
	err := s.db.QueryRow(`SELECT email_tokens.user_id FROM email_tokens
		JOIN users ON users.id = email_tokens.user_id
		WHERE email_tokens.token_hash = ? AND email_tokens.purpose = ? AND email_tokens.used_at IS NULL
		AND email_tokens.expires_at > ? AND
		((email_tokens.purpose = 'invite' AND users.status = 'invited') OR
		(email_tokens.purpose = 'reset' AND users.status = 'active'))`,
		hashToken(raw), purpose, s.now().Unix()).Scan(&userID)
	return userID, notFound(err)
}

func (s *Store) createInvitedUser(email, name string) (User, error) {
	email, err := normalizeEmail(email)
	if err != nil {
		return User{}, err
	}
	name, err = validName(name)
	if err != nil {
		return User{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO users (email, name, password_hash, super_admin, created_at, status, login_history_known)
		VALUES (?, ?, '', 0, ?, 'invited', 1)`, email, name, s.now().Unix())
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
	if err := tx.Commit(); err != nil {
		return User{}, err
	}
	return User{ID: id, Email: email, Name: name, Status: "invited", LoginHistoryKnown: true}, nil
}

func (s *Store) setEmailPassword(raw, password string) error {
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var userID int64
	var purpose, status string
	err = tx.QueryRow(`SELECT email_tokens.user_id, email_tokens.purpose, users.status
		FROM email_tokens JOIN users ON users.id = email_tokens.user_id
		WHERE email_tokens.token_hash = ? AND email_tokens.used_at IS NULL AND email_tokens.expires_at > ?`,
		hashToken(raw), s.now().Unix()).Scan(&userID, &purpose, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if purpose != "invite" && purpose != "reset" {
		return ErrNotFound
	}
	if (purpose == "invite" && status != "invited") || (purpose == "reset" && status != "active") {
		return ErrNotFound
	}
	res, err := tx.Exec(`UPDATE users SET password_hash = ?, status = CASE WHEN status = 'invited' THEN 'active' ELSE status END,
		email_verified_at = COALESCE(email_verified_at, ?), force_password_change = 0 WHERE id = ? AND status != 'disabled'`,
		hash, s.now().Unix(), userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(`UPDATE email_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL`,
		s.now().Unix(), userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM tokens WHERE user_id = ?`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM auth_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) queueEmail(userID int64, to, kind, subject, text, html string) (int64, error) {
	if kind != "invite" && kind != "reset" && kind != "password_changed" && kind != "test" {
		return 0, invalid("invalid email template")
	}
	recipient, err := mail.ParseAddress(to)
	if err != nil || recipient.Address != to {
		return 0, invalid("a valid email address is required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	id, err := queueEmailTx(tx, s.now(), userID, recipient.Address, kind, subject, text, html)
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

func queueEmailTx(tx *sql.Tx, now time.Time, userID int64, to, kind, subject, text, html string) (int64, error) {
	recipient, err := mail.ParseAddress(to)
	if err != nil || recipient.Address != to {
		return 0, invalid("a valid email address is required")
	}
	payload := ""
	if kind != "invite" && kind != "reset" {
		from := smtpConfigFromEnv().From
		address, err := mail.ParseAddress(from)
		if err != nil {
			address = &mail.Address{Name: "Keystone", Address: "noreply@localhost"}
		}
		payload = fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=keystone-boundary\r\n\r\n--keystone-boundary\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n--keystone-boundary\r\nContent-Type: text/html; charset=utf-8\r\n\r\n%s\r\n--keystone-boundary--\r\n",
			address.String(), recipient.String(), subject, text, html)
	}
	result, err := tx.Exec(`INSERT INTO email_outbox (user_id, to_addr, template, payload, status, created_at)
		VALUES (?, ?, ?, ?, 'pending', ?)`, nullableUserID(userID), recipient.Address, kind, payload, now.Unix())
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

func nullableUserID(id int64) any {
	if id <= 0 {
		return nil
	}
	return id
}

func actionEmailPayload(from, to, kind, link string) string {
	subject, action, expiry := "Set your Keystone password", "set", "seven days"
	if kind == "reset" {
		subject, action, expiry = "Reset your Keystone password", "reset", "one hour"
	}
	text := fmt.Sprintf("Use this link to %s your Keystone password. It expires in %s:\n\n%s\n", action, expiry, link)
	html := fmt.Sprintf("<p>Use this link to %s your Keystone password. It expires in %s:</p><p><a href=\"%s\">%s password</a></p>",
		action, expiry, link, action)
	return fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=keystone-boundary\r\n\r\n--keystone-boundary\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n--keystone-boundary\r\nContent-Type: text/html; charset=utf-8\r\n\r\n%s\r\n--keystone-boundary--\r\n",
		from, to, subject, text, html)
}

func (s *Store) deliverOutbox(id int64, cfg smtpConfig, issuer string) error {
	var to, payload, kind string
	var userID sql.NullInt64
	if err := s.db.QueryRow(`SELECT to_addr, payload, template, user_id FROM email_outbox WHERE id = ?`,
		id).Scan(&to, &payload, &kind, &userID); err != nil {
		return notFound(err)
	}
	var token string
	if kind == "invite" || kind == "reset" {
		if !userID.Valid {
			_, updateErr := s.db.Exec(`UPDATE email_outbox SET status = 'failed',
				error = 'associated account no longer exists', payload = '' WHERE id = ?`, id)
			return errors.Join(ErrNotFound, updateErr)
		}
		var currentEmail, status string
		if err := s.db.QueryRow(`SELECT email, status FROM users WHERE id = ?`, userID.Int64).
			Scan(&currentEmail, &status); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				_, updateErr := s.db.Exec(`UPDATE email_outbox SET status = 'failed',
					error = 'associated account no longer exists', payload = '' WHERE id = ?`, id)
				return errors.Join(ErrNotFound, updateErr)
			}
			return err
		}
		if currentEmail != to || (kind == "invite" && status != "invited") || (kind == "reset" && status != "active") {
			_, updateErr := s.db.Exec(`UPDATE email_outbox SET status = 'failed',
				error = 'recipient or account status changed; create a new message', payload = '' WHERE id = ?`, id)
			return errors.Join(ErrNotFound, updateErr)
		}
		ttl := resetTokenTTL
		if kind == "invite" {
			ttl = inviteTokenTTL
		}
		var err error
		token, err = s.createEmailToken(userID.Int64, kind, ttl)
		if err != nil {
			return err
		}
		from := cfg.From
		if from == "" {
			from = "Keystone <noreply@localhost>"
		}
		link := strings.TrimRight(issuer, "/") + "/set-password?token=" + url.QueryEscape(token)
		payload = actionEmailPayload(from, to, kind, link)
	}
	err := cfg.send(to, payload)
	if err != nil {
		var cleanupErr error
		if token != "" {
			_, cleanupErr = s.db.Exec(`UPDATE email_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL`,
				s.now().Unix(), hashToken(token))
		}
		_, updateErr := s.db.Exec(`UPDATE email_outbox SET status = 'failed', error = ?, payload = '' WHERE id = ?`, err.Error(), id)
		return errors.Join(err, cleanupErr, updateErr)
	}
	_, err = s.db.Exec(`UPDATE email_outbox SET status = 'sent', error = '', sent_at = ? WHERE id = ?`,
		s.now().Unix(), id)
	return err
}

type outboxMessage struct {
	ID       int64
	To       string
	Template string
	Status   string
	Error    string
	Created  string
}

func (s *Store) listOutbox() ([]outboxMessage, error) {
	rows, err := s.db.Query(`SELECT id, to_addr, template, status, error, created_at
		FROM email_outbox ORDER BY CASE status WHEN 'failed' THEN 0 WHEN 'pending' THEN 1 ELSE 2 END, id DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []outboxMessage
	for rows.Next() {
		var m outboxMessage
		var created int64
		if err := rows.Scan(&m.ID, &m.To, &m.Template, &m.Status, &m.Error, &created); err != nil {
			return nil, err
		}
		m.Created = time.Unix(created, 0).UTC().Format("2006-01-02 15:04 UTC")
		result = append(result, m)
	}
	return result, rows.Err()
}

func (s *Store) pendingOutboxIDs() ([]int64, error) {
	rows, err := s.db.Query(`SELECT id FROM email_outbox WHERE status = 'pending' ORDER BY id LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) resetOutbox(id int64) error {
	res, err := s.db.Exec(`UPDATE email_outbox SET status = 'pending', error = '' WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Server) dispatchOutbox(id int64) {
	s.mailMu.Lock()
	if s.mailIDs[id] {
		s.mailMu.Unlock()
		return
	}
	s.mailIDs[id] = true
	select {
	case s.mailJobs <- id:
		s.mailMu.Unlock()
	default:
		delete(s.mailIDs, id)
		s.mailMu.Unlock()
		log.Printf("email outbox %d remains pending; mail queue is full", id)
	}
}

func (s *Server) emailDeliveryWorker() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	s.dispatchPendingOutbox()
	for {
		select {
		case id := <-s.mailJobs:
			logEmailError(s.store.deliverOutbox(id, s.smtp, s.issuer))
			s.mailMu.Lock()
			delete(s.mailIDs, id)
			s.mailMu.Unlock()
		case <-ticker.C:
			s.dispatchPendingOutbox()
		}
	}
}

func (s *Server) dispatchPendingOutbox() {
	ids, err := s.store.pendingOutboxIDs()
	if err != nil {
		log.Printf("read pending email outbox: %v", err)
		return
	}
	for _, id := range ids {
		s.dispatchOutbox(id)
	}
}

func (s *Server) queueAndSend(userID int64, to, kind, subject, text, html string) (int64, error) {
	id, err := s.store.queueEmail(userID, to, kind, subject, text, html)
	if err != nil {
		return 0, err
	}
	s.dispatchOutbox(id)
	return id, nil
}

func (s *Server) queueActionEmail(u User, purpose string) (int64, error) {
	if purpose != "invite" && purpose != "reset" {
		return 0, invalid("invalid email template")
	}
	id, err := s.store.queueEmail(u.ID, u.Email, purpose, "", "", "")
	if err == nil {
		s.dispatchOutbox(id)
	}
	return id, err
}

func (s *Server) handleForgotPasswordForm(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "forgot_password.html", pageData{Title: "Forgot password"})
}

func (s *Server) handleForgotPassword(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	rawEmail := r.PostFormValue("email")
	if !s.allowBrowserAttempt(w, r, ForgotPasswordRateLimit, rawEmail, "forgot_password.html", "Forgot password", nil) {
		return
	}
	email, err := normalizeEmail(rawEmail)
	if err == nil {
		if u, lookupErr := s.store.UserByEmail(email); lookupErr == nil && u.Status != "disabled" {
			_, _ = s.queueActionEmail(u, "reset")
		}
	}
	if wait := 200*time.Millisecond - time.Since(started); wait > 0 {
		time.Sleep(wait)
	}
	p := pageData{Title: "Forgot password", Flash: "If an account exists for that email, a password reset link is on its way."}
	if isHTMX(r) {
		s.execute(w, http.StatusOK, "forgot_password.html", "content", p)
		return
	}
	s.render(w, http.StatusOK, "forgot_password.html", p)
}

func logEmailError(err error) {
	if err != nil {
		log.Printf("email delivery failed: %v", err)
	}
}

func (s *Server) handleSetPasswordForm(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	data := map[string]string{"Token": token}
	if _, err := s.store.peekEmailToken(token, "invite"); errors.Is(err, ErrNotFound) {
		if _, resetErr := s.store.peekEmailToken(token, "reset"); errors.Is(resetErr, ErrNotFound) {
			s.render(w, http.StatusGone, "set_password.html", pageData{Title: "Set password", Error: "This link is invalid, expired or already used.",
				Data: data})
			return
		}
	} else if err == nil && s.githubConfigured() {
		data["GitHub"] = "on" // invites may be accepted with GitHub instead of a password
	}
	s.render(w, http.StatusOK, "set_password.html", pageData{Title: "Set password", Data: data})
}

func (s *Server) handleSetPassword(w http.ResponseWriter, r *http.Request) {
	token := r.PostFormValue("token")
	password := r.PostFormValue("password")
	err := error(nil)
	if password != r.PostFormValue("confirm_password") {
		err = invalid("passwords do not match")
	} else {
		err = s.store.setEmailPassword(token, password)
	}
	if err != nil {
		status, message := userMessage(err)
		if errors.Is(err, ErrNotFound) {
			status, message = http.StatusGone, "This link is invalid, expired or already used."
		}
		if isHTMX(r) {
			s.htmxError(w, status, message)
			return
		}
		s.render(w, status, "set_password.html", pageData{Title: "Set password", Error: message,
			Data: map[string]string{"Token": token}})
		return
	}
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", "/login")
		w.WriteHeader(http.StatusOK)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleAdminReset(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "User not found.")
		return
	}
	u, err := s.store.UserByID(id)
	if err == nil && u.Status != "active" {
		err = invalid("only active users can be sent a reset email")
	}
	if err == nil {
		_, err = s.queueActionEmail(u, "reset")
	}
	if err == nil {
		err = s.store.addUserAudit(actor.ID, id, "user_reset_email_requested")
	}
	s.managedUserResult(w, r, actor, sess, id, err)
}

func (s *Server) handleResendInvite(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "User not found.")
		return
	}
	u, err := s.store.UserByID(id)
	if err == nil && u.Status != "invited" {
		err = invalid("only invited users can be sent an invite")
	}
	if err == nil {
		_, err = s.queueActionEmail(u, "invite")
	}
	if err == nil {
		err = s.store.addUserAudit(actor.ID, id, "user_invite_resend_requested")
	}
	s.managedUserResult(w, r, actor, sess, id, err)
}

func (s *Server) handleTemporaryPassword(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "User not found.")
		return
	}
	password := randomToken()[:16]
	err := s.store.setTemporaryPassword(actor.ID, id, password)
	if err != nil {
		s.managedUserResult(w, r, actor, sess, id, err)
		return
	}
	data, err := s.managedUser(id, sess)
	if err != nil {
		status, message := userMessage(err)
		s.renderError(w, r, status, message)
		return
	}
	data.TempPassword = password
	if isHTMX(r) {
		s.execute(w, http.StatusOK, "user_detail.html", "user-details", data)
		return
	}
	p := newPage("User", actor, sess, data)
	s.render(w, http.StatusOK, "user_detail.html", p)
}

func (s *Server) handleEmailSettings(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	messages, err := s.store.listOutbox()
	if err != nil {
		status, msg := userMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	cfg := s.smtp
	data := map[string]any{"Configured": cfg.configured(), "From": cfg.From, "Messages": messages, "CSRF": sess.CSRF}
	p := newPage("Email settings", actor, sess, data)
	s.render(w, http.StatusOK, "email_settings.html", p)
}

func (s *Server) handleSendTestEmail(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	id, err := s.queueAndSend(0, actor.Email, "test", "Keystone test email",
		"This is a test email from Keystone.", "<p>This is a test email from Keystone.</p>")
	if id > 0 {
		err = errors.Join(err, s.store.addAudit(actor.ID, "email_test_requested", "email_outbox", strconv.FormatInt(id, 10)))
	}
	s.formResult(w, r, err, func(status int, msg string) {
		p := pageData{Title: "Email settings", User: &actor, CSRF: sess.CSRF, Error: msg,
			Data: map[string]any{"Configured": s.smtp.configured(), "From": s.smtp.From, "Messages": []outboxMessage{}}}
		s.render(w, status, "email_settings.html", p)
	}, "email_settings.html", "email-settings", map[string]any{"Configured": s.smtp.configured(), "From": s.smtp.From}, "/admin/settings/email")
}

func (s *Server) handleResendOutbox(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		err = ErrNotFound
	} else {
		err = s.store.resetOutbox(id)
		if err == nil {
			s.dispatchOutbox(id)
			err = s.store.addAudit(actor.ID, "email_outbox_resend_requested", "email_outbox", strconv.FormatInt(id, 10))
		}
	}
	s.formResult(w, r, err, func(status int, msg string) {
		s.renderError(w, r, status, msg)
	}, "", "", nil, "/admin/settings/email")
}

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	u, err := s.store.createInvitedUser(r.PostFormValue("email"), r.PostFormValue("name"))
	if err == nil {
		_, err = s.queueActionEmail(u, "invite")
	}
	s.formResult(w, r, err, func(status int, msg string) { s.showUsers(w, status, actor, sess, msg) },
		"users.html", "user-item", u, "/admin/users")
}
