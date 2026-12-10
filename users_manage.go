package main

import (
	"errors"
	"net/http"
	"strconv"
	"time"
)

// CreateLoginSession records a successful interactive login and creates its
// session together, conditional on the credentials and account still being valid.
func (s *Store) CreateLoginSession(u User, ttl time.Duration) (string, Session, error) {
	raw := randomToken()
	now := s.now()
	sess := Session{UserID: u.ID, CSRF: randomToken(), AuthTime: now.Unix()}
	tx, err := s.db.Begin()
	if err != nil {
		return "", Session{}, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE users SET status = 'active', last_login_at = ?
		WHERE id = ? AND status = 'active' AND password_hash = ?`, now.Unix(), u.ID, u.PasswordHash)
	if err != nil {
		return "", Session{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", Session{}, ErrNotFound
	}
	_, err = tx.Exec(`INSERT INTO sessions (token_hash, user_id, csrf, auth_time, expires_at) VALUES (?, ?, ?, ?, ?)`,
		hashToken(raw), u.ID, sess.CSRF, sess.AuthTime, now.Add(ttl).Unix())
	if err != nil {
		return "", Session{}, err
	}
	if err := tx.Commit(); err != nil {
		return "", Session{}, err
	}
	return raw, sess, nil
}

func (s *Store) updateManagedUser(actor, id int64, email, name string) error {
	email, err := normalizeEmail(email)
	if err != nil {
		return err
	}
	name, err = validName(name)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var oldEmail string
	if err := tx.QueryRow(`SELECT email FROM users WHERE id = ?`, id).Scan(&oldEmail); err != nil {
		return notFound(err)
	}
	res, err := tx.Exec(`UPDATE users SET email = ?, name = ?,
		email_verified_at = CASE WHEN email != ? THEN NULL ELSE email_verified_at END WHERE id = ?`, email, name, email, id)
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if oldEmail != email {
		if _, err := tx.Exec(`UPDATE email_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL`, s.now().Unix(), id); err != nil {
			return err
		}
	}
	if err := recordAudit(tx, &actor, "user_updated", "user", strconv.FormatInt(id, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) setUserDisabled(actor, id int64, disabled bool) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	action := "user_enabled"
	query := `UPDATE users SET status = COALESCE(status_before_disabled, 'active'), status_before_disabled = NULL
		WHERE id = ? AND status = 'disabled'`
	if disabled {
		action = "user_disabled"
		query = `UPDATE users SET status_before_disabled = status, status = 'disabled'
			WHERE id = ? AND status IN ('active', 'invited')
			AND (super_admin = 0 OR status != 'active' OR
			(SELECT COUNT(*) FROM users WHERE super_admin = 1 AND status = 'active') > 1)`
	}
	res, err := tx.Exec(query, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var exists int
		if err := tx.QueryRow(`SELECT 1 FROM users WHERE id = ?`, id).Scan(&exists); err != nil {
			return notFound(err)
		}
		return invalid("user cannot be changed to that status; at least one active super admin must remain")
	}
	if disabled {
		for _, table := range []string{"sessions", "tokens", "auth_codes"} {
			if _, err := tx.Exec(`DELETE FROM `+table+` WHERE user_id = ?`, id); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`UPDATE email_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL`, s.now().Unix(), id); err != nil {
			return err
		}
	}
	if err := recordAudit(tx, &actor, action, "user", strconv.FormatInt(id, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) setTemporaryPassword(actor, id int64, password string) error {
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE users SET password_hash = ?, status = 'active', force_password_change = 1
		WHERE id = ? AND status != 'disabled'`, hash, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var exists int
		if err := tx.QueryRow(`SELECT 1 FROM users WHERE id = ?`, id).Scan(&exists); err != nil {
			return notFound(err)
		}
		return invalid("disabled users cannot be assigned a temporary password")
	}
	for _, table := range []string{"sessions", "tokens", "auth_codes"} {
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE user_id = ?`, id); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE email_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL`, s.now().Unix(), id); err != nil {
		return err
	}
	if err := recordAudit(tx, &actor, "user_temporary_password_set", "user", strconv.FormatInt(id, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) verifyUserEmail(actor, id, cohortID int64, email string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if cohortID != 0 {
		var allowed bool
		err := tx.QueryRow(`SELECT EXISTS(
			SELECT 1 FROM cohorts c
			JOIN cohort_members target ON target.cohort_id = c.id AND target.user_id = ?
			JOIN users actor ON actor.id = ? AND actor.status = 'active'
			WHERE c.id = ? AND c.archived_at IS NULL AND
			(actor.super_admin = 1 OR EXISTS (SELECT 1 FROM cohort_members a WHERE a.cohort_id = c.id AND a.user_id = actor.id AND a.role = 'instructor')
			OR EXISTS (SELECT 1 FROM org_admins a WHERE a.org_id = c.org_id AND a.user_id = actor.id)))`,
			id, actor, cohortID).Scan(&allowed)
		if err != nil {
			return err
		}
		if !allowed {
			return ErrNotFound
		}
	}
	var actualEmail string
	var verifiedAt *int64
	if err := tx.QueryRow(`SELECT email, email_verified_at FROM users WHERE id = ?`, id).Scan(&actualEmail, &verifiedAt); err != nil {
		return notFound(err)
	}
	if email != actualEmail {
		return invalid("email has changed; reload the page before verifying")
	}
	if verifiedAt != nil {
		return nil
	}
	if _, err := tx.Exec(`UPDATE users SET email_verified_at = ? WHERE id = ?`, s.now().Unix(), id); err != nil {
		return err
	}
	if err := recordAudit(tx, &actor, "user_email_verified", "user", strconv.FormatInt(id, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) deleteManagedUser(actor, id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM users WHERE id = ? AND last_login_at IS NULL AND login_history_known = 1
		AND (super_admin = 0 OR status != 'active' OR
		(SELECT COUNT(*) FROM users WHERE super_admin = 1 AND status = 'active') > 1)`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var exists int
		if err := tx.QueryRow(`SELECT 1 FROM users WHERE id = ?`, id).Scan(&exists); err != nil {
			return notFound(err)
		}
		return invalid("only users known to have never signed in can be deleted, and at least one active super admin must remain")
	}
	if err := recordAudit(tx, &actor, "user_deleted", "user", strconv.FormatInt(id, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

type managedUserData struct {
	User             User
	CSRF             string
	LastLogin        string
	TempPassword     string
	OrgAdminOf       []Org
	AvailableOrgs    []Org
	Cohorts          []personCohort
	AvailableCohorts []Cohort
	Apps             []personAppAccess
	Activity         []AuditEvent
	TestGitHub       testGitHub // test identity settings, for the assign form
	TestGitHubActive bool       // the person's test identity currently counts
}

func (s *Server) managedUser(id int64, sess Session) (managedUserData, error) {
	u, err := s.store.UserByID(id)
	d := managedUserData{User: u, CSRF: sess.CSRF, LastLogin: "Never", TestGitHub: s.store.testGitHub,
		TestGitHubActive: s.store.testGitHub.connected(u.GitHub, u.GitHubID)}
	if err != nil {
		return d, err
	}
	if u.LastLoginAt != nil {
		d.LastLogin = time.Unix(*u.LastLoginAt, 0).UTC().Format("2006-01-02 15:04:05 UTC")
	} else if !u.LoginHistoryKnown {
		d.LastLogin = "Unknown"
	}
	d.OrgAdminOf, err = s.store.UserOrgAdminMemberships(id)
	if err != nil {
		return d, err
	}
	d.AvailableOrgs, err = s.store.AvailableOrgAdminMemberships(id)
	if err != nil {
		return d, err
	}
	d.Cohorts, d.Apps, d.Activity, err = s.store.personOverview(id, d.OrgAdminOf)
	if err != nil {
		return d, err
	}
	d.AvailableCohorts, err = s.store.availablePersonCohorts(id)
	return d, err
}

func (s *Server) showUser(w http.ResponseWriter, r *http.Request, status int, actor User, sess Session, msg string) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "User not found.")
		return
	}
	d, err := s.managedUser(id, sess)
	if err != nil {
		st, text := userMessage(err)
		s.renderError(w, r, st, text)
		return
	}
	p := newPage("User", actor, sess, d)
	p.Error = msg
	s.render(w, status, "user_detail.html", p)
}

func (s *Server) handleUser(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	s.showUser(w, r, http.StatusOK, actor, sess, "")
}

func (s *Server) managedUserResult(w http.ResponseWriter, r *http.Request, actor User, sess Session, id int64, err error) {
	if err == nil && isHTMX(r) {
		var d managedUserData
		d, err = s.managedUser(id, sess)
		if err == nil {
			s.execute(w, http.StatusOK, "user_detail.html", "user-details", d)
			return
		}
	}
	if errors.Is(err, ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "User not found.")
		return
	}
	s.formResult(w, r, err, func(status int, msg string) { s.showUser(w, r, status, actor, sess, msg) },
		"", "", nil, "/admin/users/"+strconv.FormatInt(id, 10))
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "User not found.")
		return
	}
	err := s.store.updateManagedUser(actor.ID, id, r.PostFormValue("email"), r.PostFormValue("name"))
	s.managedUserResult(w, r, actor, sess, id, err)
}

func (s *Server) handleAdminSetPassword(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "User not found.")
		return
	}
	password := r.PostFormValue("password")
	var err error
	if password != r.PostFormValue("confirm_password") {
		err = invalid("passwords do not match")
	} else {
		err = s.store.setTemporaryPassword(actor.ID, id, password)
	}
	if err == nil && id == actor.ID {
		s.setSessionCookie(w, "", -1)
		if isHTMX(r) {
			w.Header().Set("HX-Redirect", "/login")
			w.WriteHeader(http.StatusOK)
		} else {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		}
		return
	}
	s.managedUserResult(w, r, actor, sess, id, err)
}

func (s *Server) handleAdminVerifyEmail(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "User not found.")
		return
	}
	err := s.store.verifyUserEmail(actor.ID, id, 0, r.PostFormValue("email"))
	s.managedUserResult(w, r, actor, sess, id, err)
}

func (s *Server) handleCohortVerifyEmail(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	c, ok := s.cohortForAdmin(w, r, actor)
	if !ok {
		return
	}
	if s.cohortIsArchived(c.ID) {
		s.membersResult(w, r, c, actor, sess, invalid("archived cohorts are read-only"))
		return
	}
	id, ok := pathID(r, "uid")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "User not found.")
		return
	}
	err := s.store.verifyUserEmail(actor.ID, id, c.ID, r.PostFormValue("email"))
	if errors.Is(err, ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "User not found.")
		return
	}
	s.membersResult(w, r, c, actor, sess, err)
}

func (s *Server) changeUserStatus(w http.ResponseWriter, r *http.Request, actor User, sess Session, disabled bool) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "User not found.")
		return
	}
	err := s.store.setUserDisabled(actor.ID, id, disabled)
	if err == nil && disabled && id == actor.ID {
		s.setSessionCookie(w, "", -1)
		if isHTMX(r) {
			w.Header().Set("HX-Redirect", "/login")
			w.WriteHeader(http.StatusOK)
		} else {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		}
		return
	}
	s.managedUserResult(w, r, actor, sess, id, err)
}

func (s *Server) handleDisableUser(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	s.changeUserStatus(w, r, actor, sess, true)
}

func (s *Server) handleEnableUser(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	s.changeUserStatus(w, r, actor, sess, false)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request, actor User, sess Session) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "User not found.")
		return
	}
	err := s.store.deleteManagedUser(actor.ID, id)
	if err != nil {
		s.managedUserResult(w, r, actor, sess, id, err)
		return
	}
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", "/admin/users")
		return
	}
	http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
}
