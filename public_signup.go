package main

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"
)

// Public sign-up: an organization can let anyone create an account. A super
// admin turns it on by choosing a sign-up cohort; new accounts join it as
// students, so app access is granted to that cohort as usual. Signing up
// creates an invited account and sends the normal invite email, which proves
// the address and lets the person set a password or continue with GitHub.
// Responses never reveal whether an email already has an account.

// orgSignupCohort returns the org's sign-up cohort, or 0 when sign-up is off.
func (s *Store) orgSignupCohort(orgID int64) (int64, error) {
	var id sql.NullInt64
	err := s.db.QueryRow(`SELECT signup_cohort_id FROM orgs WHERE id = ?`, orgID).Scan(&id)
	return id.Int64, notFound(err)
}

// setOrgSignupCohort turns public sign-up on (into cohortID, an active cohort
// of the org) or off (cohortID 0).
func (s *Store) setOrgSignupCohort(actor, orgID, cohortID int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var orgName string
	if err := tx.QueryRow(`SELECT name FROM orgs WHERE id = ?`, orgID).Scan(&orgName); err != nil {
		return notFound(err)
	}
	detail := "off"
	var value any
	if cohortID != 0 {
		var name string
		err := tx.QueryRow(`SELECT name FROM cohorts WHERE id = ? AND org_id = ? AND archived_at IS NULL`, cohortID, orgID).Scan(&name)
		if errors.Is(err, sql.ErrNoRows) {
			return invalid("choose an active cohort of this organization")
		}
		if err != nil {
			return err
		}
		value, detail = cohortID, "into "+name
	}
	if _, err := tx.Exec(`UPDATE orgs SET signup_cohort_id = ? WHERE id = ?`, value, orgID); err != nil {
		return err
	}
	if err := recordAuditWithDetailAt(tx, &actor, "org_signup_updated", "org", strconv.FormatInt(orgID, 10), detail, s.now().Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// signupClient is the app a person signed up from, if any.
func (s *Store) signupClient(userID int64) string {
	var id string
	_ = s.db.QueryRow(`SELECT signup_client FROM users WHERE id = ?`, userID).Scan(&id)
	return id
}

// signUpLearner creates an invited account in the sign-up cohort and queues
// its invite. An existing invited account gets a fresh invite; any other
// existing account is left alone. It returns the queued outbox id (0 if none).
func (s *Store) signUpLearner(email, name string, cohortID int64, clientID string) (int64, error) {
	email, err := normalizeEmail(email)
	if err != nil {
		return 0, err
	}
	name, err = validName(name)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var existingID int64
	var status string
	err = tx.QueryRow(`SELECT id, status FROM users WHERE email = ?`, email).Scan(&existingID, &status)
	switch {
	case err == nil && status == "invited":
		outbox, err := queueEmailTx(tx, s.now(), existingID, email, "invite", "", "", "")
		if err != nil {
			return 0, err
		}
		return outbox, tx.Commit()
	case err == nil:
		return 0, nil
	case !errors.Is(err, sql.ErrNoRows):
		return 0, err
	}
	at := s.now().Unix()
	res, err := tx.Exec(`INSERT INTO users (email, name, password_hash, super_admin, created_at, status, login_history_known, signup_client)
		VALUES (?, ?, '', 0, ?, 'invited', 1, ?)`, email, name, at, clientID)
	if isUnique(err) {
		return 0, nil // signed up concurrently; same answer either way
	}
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	target := strconv.FormatInt(id, 10)
	if err := recordAuditWithDetailAt(tx, nil, "user_signed_up", "user", target, name+" <"+email+">", at); err != nil {
		return 0, err
	}
	if _, _, err := setMemberTx(tx, cohortID, id, RoleStudent); err != nil {
		return 0, err
	}
	if err := recordAuditWithDetailAt(tx, nil, "cohort_member_added", "cohort_member",
		strconv.FormatInt(cohortID, 10)+":"+target, name+" <"+email+"> signed up", at); err != nil {
		return 0, err
	}
	outbox, err := queueEmailTx(tx, s.now(), id, email, "invite", "", "", "")
	if err != nil {
		return 0, err
	}
	return outbox, tx.Commit()
}

type signupPage struct {
	Org      Org
	ClientID string
	AppName  string
	Email    string
	Name     string
	Done     bool
}

// signupOrg loads an org whose public sign-up is on.
func (s *Server) signupOrg(slug string) (Org, int64, error) {
	var org Org
	var cohortID sql.NullInt64
	err := s.store.db.QueryRow(`SELECT o.id, o.slug, o.name, o.signup_cohort_id FROM orgs o
		JOIN cohorts c ON c.id = o.signup_cohort_id AND c.archived_at IS NULL WHERE o.slug = ?`, slug).
		Scan(&org.ID, &org.Slug, &org.Name, &cohortID)
	return org, cohortID.Int64, notFound(err)
}

// signupApp returns an enabled app with a home URL to return to, or "".
func (s *Server) signupApp(clientID string) (string, string) {
	if clientID == "" {
		return "", ""
	}
	app, err := s.store.appByID(clientID)
	if err != nil || app.Disabled || app.HomeURL == "" {
		return "", ""
	}
	return app.ID, app.Name
}

func (s *Server) renderSignup(w http.ResponseWriter, status int, d signupPage, msg string) {
	s.render(w, status, "signup.html", pageData{Title: "Create your account", Error: msg, Data: d})
}

func (s *Server) handleSignupForm(w http.ResponseWriter, r *http.Request) {
	org, _, err := s.signupOrg(r.PathValue("org"))
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Sign-up is not available here.")
		return
	}
	d := signupPage{Org: org}
	d.ClientID, d.AppName = s.signupApp(r.URL.Query().Get("client_id"))
	s.renderSignup(w, http.StatusOK, d, "")
}

func (s *Server) handleSignup(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	org, cohortID, err := s.signupOrg(r.PathValue("org"))
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Sign-up is not available here.")
		return
	}
	d := signupPage{Org: org, Email: r.PostFormValue("email"), Name: r.PostFormValue("name")}
	d.ClientID, d.AppName = s.signupApp(r.PostFormValue("client_id"))
	if !s.allowBrowserAttempt(w, r, SignupRateLimit, d.Email, "signup.html", "Create your account", nil) {
		return
	}
	outbox, err := s.store.signUpLearner(d.Email, d.Name, cohortID, d.ClientID)
	if err != nil {
		status, msg := userMessage(err)
		if isHTMX(r) {
			s.htmxError(w, status, msg)
			return
		}
		s.renderSignup(w, status, d, msg)
		return
	}
	if outbox != 0 {
		s.dispatchOutbox(outbox)
	}
	// Answer in about the same time whether or not an account existed.
	if wait := 200*time.Millisecond - time.Since(started); wait > 0 {
		time.Sleep(wait)
	}
	d.Done = true
	if isHTMX(r) {
		s.execute(w, http.StatusOK, "signup.html", "signup-done", d)
		return
	}
	s.renderSignup(w, http.StatusOK, d, "")
}

// signupContinue returns the app a newly activated person signed up from, once,
// then forgets it.
func (s *Server) signupContinue(u User) *App {
	clientID := s.store.signupClient(u.ID)
	if clientID == "" {
		return nil
	}
	if _, err := s.store.db.Exec(`UPDATE users SET signup_client = '' WHERE id = ?`, u.ID); err != nil {
		log.Printf("clear sign-up app: %v", err)
	}
	app, err := s.store.appByID(clientID)
	if err != nil || app.Disabled || app.HomeURL == "" {
		return nil
	}
	return &app
}
