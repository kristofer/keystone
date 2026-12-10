package main

import (
	"errors"
	"log"
	"net/http"
	"strconv"
)

// ---- login / logout ----

func (s *Server) handleLoginForm(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.URL.Query().Get("next"))
	if _, _, ok := s.currentSession(r); ok {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	s.renderLogin(w, http.StatusOK, next, "", "")
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.PostFormValue("next"))
	email := r.PostFormValue("email")
	if !s.allowBrowserAttempt(w, r, LoginRateLimit, email, "login.html", "Sign in", s.loginData(next, email)) {
		return
	}
	u, err := s.store.Authenticate(email, r.PostFormValue("password"))
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			log.Printf("login: %v", err)
		}
		s.renderLogin(w, http.StatusUnauthorized, next, email, "Invalid email or password.")
		return
	}
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.store.DeleteSession(c.Value)
	}
	raw, _, err := s.store.CreateLoginSession(u, sessionTTL)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			s.renderLogin(w, http.StatusUnauthorized, next, email, "Invalid email or password.")
			return
		}
		status, msg := userMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	s.setSessionCookie(w, raw, int(sessionTTL.Seconds()))
	if u.ForcePasswordChange {
		http.Redirect(w, r, "/account/password", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.store.DeleteSession(c.Value)
	}
	s.setSessionCookie(w, "", -1)
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", "/login")
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleLogoutEverywhere(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	tx, err := s.store.db.Begin()
	if err == nil {
		defer tx.Rollback()
		for _, table := range []string{"sessions", "tokens", "auth_codes"} {
			if _, err = tx.Exec(`DELETE FROM `+table+` WHERE user_id = ?`, u.ID); err != nil {
				break
			}
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		status, msg := userMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	s.setSessionCookie(w, "", -1)
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", "/login")
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---- dashboard ----

func (s *Server) dashboard(w http.ResponseWriter, status int, u User, sess Session, errMsg, flash string) {
	ms, err := s.store.Memberships(u.ID)
	if err != nil {
		status, errMsg = userMessage(err)
	}
	var rosters []membersData
	seen := map[int64]bool{}
	for _, m := range ms {
		if cohortStaffRole(m.Role) {
			roster, err := s.members(m.Cohort, sess)
			if err != nil {
				status, errMsg = userMessage(err)
				break
			}
			rosters = append(rosters, roster)
			seen[m.ID] = true
		}
	}
	orgCohorts, err := s.orgAdminCohorts(u.ID)
	if err != nil {
		status, errMsg = userMessage(err)
	} else {
		for _, c := range orgCohorts {
			if seen[c.ID] {
				continue
			}
			roster, err := s.members(c, sess)
			if err != nil {
				status, errMsg = userMessage(err)
				break
			}
			rosters = append(rosters, roster)
		}
	}
	var available []App
	apps, err := s.store.listApps()
	if err != nil {
		status, errMsg = userMessage(err)
	} else {
		for _, app := range apps {
			allowed, _, err := s.store.checkAppAccess(s.store.db, u.ID, app.ID)
			if err != nil {
				status, errMsg = userMessage(err)
				break
			}
			if allowed {
				available = append(available, app)
			}
		}
	}
	p := newPage("My account", u, sess, map[string]any{"Memberships": ms, "Rosters": rosters, "Apps": available,
		"Continue": s.signupContinue(u)})
	p.Error, p.Flash = errMsg, flash
	s.render(w, status, "dashboard.html", p)
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	s.dashboard(w, http.StatusOK, u, sess, "", "")
}

func (s *Server) orgAdminCohorts(userID int64) ([]Cohort, error) {
	rows, err := s.store.db.Query(`SELECT `+cohortCols+` FROM cohorts c
		JOIN orgs o ON o.id = c.org_id JOIN org_admins a ON a.org_id = o.id
		WHERE a.user_id = ? ORDER BY o.slug, c.slug`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var cohorts []Cohort
	for rows.Next() {
		c, err := scanCohort(rows)
		if err != nil {
			return nil, err
		}
		cohorts = append(cohorts, c)
	}
	return cohorts, rows.Err()
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	var err error
	var nextSessionToken string
	if !checkPassword(u.PasswordHash, r.PostFormValue("current_password")) {
		err = invalid("current password is incorrect")
	} else {
		nextSessionToken, err = s.store.SetPassword(u.ID, r.PostFormValue("new_password"), sess.token)
	}
	if err != nil {
		status, msg := userMessage(err)
		if isHTMX(r) {
			s.htmxError(w, status, msg)
			return
		}
		s.dashboard(w, status, u, sess, msg, "")
		return
	}
	s.setSessionCookie(w, nextSessionToken, int(sessionTTL.Seconds()))
	if isHTMX(r) {
		s.execute(w, http.StatusOK, "dashboard.html", "password-changed", nil)
		return
	}
	s.dashboard(w, http.StatusOK, u, sess, "", "Password changed.")
}

func (s *Server) handlePasswordForm(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	p := newPage("Change password", u, sess, nil)
	if u.ForcePasswordChange {
		p.Flash = "Your temporary password must be changed before continuing."
	}
	s.render(w, http.StatusOK, "password.html", p)
}

// formResult finishes a create/update form: HTMX requests get a fragment,
// normal submissions are redirected (POST/redirect/GET) or shown the error.
func (s *Server) formResult(w http.ResponseWriter, r *http.Request, err error, showPage func(status int, msg string), page, fragment string, fragData any, redirect string) {
	if err != nil {
		status, msg := userMessage(err)
		if isHTMX(r) {
			s.htmxError(w, status, msg)
			return
		}
		showPage(status, msg)
		return
	}
	if isHTMX(r) {
		s.execute(w, http.StatusOK, page, fragment, fragData)
		return
	}
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

func pathID(r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	return id, err == nil && id > 0
}

// ---- super admin: orgs and cohorts ----

func (s *Server) showOrgs(w http.ResponseWriter, status int, u User, sess Session, errMsg string) {
	orgs, err := s.store.ListOrgs()
	if err != nil {
		status, errMsg = userMessage(err)
	}
	p := newPage("Organizations", u, sess, map[string]any{"Orgs": orgs})
	p.Error = errMsg
	s.render(w, status, "orgs.html", p)
}

func (s *Server) handleOrgs(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	s.showOrgs(w, http.StatusOK, u, sess, "")
}

func (s *Server) handleCreateOrg(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	org, err := s.store.CreateOrgWithAudit(u.ID, r.PostFormValue("slug"), r.PostFormValue("name"))
	s.formResult(w, r, err, func(status int, msg string) { s.showOrgs(w, status, u, sess, msg) },
		"orgs.html", "org-item", org, "/admin/orgs")
}

func (s *Server) showOrg(w http.ResponseWriter, r *http.Request, status int, u User, sess Session, errMsg string) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Organization not found.")
		return
	}
	org, err := s.store.OrgByID(id)
	if err != nil {
		st, msg := userMessage(err)
		s.renderError(w, r, st, msg)
		return
	}
	cohorts, err := s.store.ListCohorts(id)
	if err != nil {
		status, errMsg = userMessage(err)
	}
	admins, err := s.store.OrgAdmins(id)
	if err != nil {
		status, errMsg = userMessage(err)
	}
	p := newPage(org.Name, u, sess, map[string]any{"Org": org, "Cohorts": cohorts, "OrgAdmins": admins, "CSRF": sess.CSRF})
	p.Error = errMsg
	s.render(w, status, "org.html", p)
}

func (s *Server) handleOrg(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	s.showOrg(w, r, http.StatusOK, u, sess, "")
}

func (s *Server) handleCreateCohort(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Organization not found.")
		return
	}
	c, err := s.store.CreateCohortWithAudit(u.ID, id, r.PostFormValue("slug"), r.PostFormValue("name"))
	if errors.Is(err, ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Organization not found.")
		return
	}
	s.formResult(w, r, err, func(status int, msg string) { s.showOrg(w, r, status, u, sess, msg) },
		"org.html", "cohort-item", c, "/admin/orgs/"+strconv.FormatInt(id, 10))
}

// ---- super admin: users ----

func (s *Server) showUsers(w http.ResponseWriter, status int, u User, sess Session, errMsg string) {
	users, err := s.store.ListUsers()
	if err != nil {
		status, errMsg = userMessage(err)
	}
	p := newPage("Users", u, sess, map[string]any{"Users": users})
	p.Error = errMsg
	s.render(w, status, "users.html", p)
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	s.showPeople(w, r, http.StatusOK, u, sess, "")
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	err := error(nil)
	if r.PostFormValue("password") != "" {
		err = invalid("new users set their own password from the email invitation")
	}
	var nu User
	if err == nil {
		nu, err = s.store.createInvitedUserWithAudit(u.ID, r.PostFormValue("email"), r.PostFormValue("name"),
			r.PostFormValue("super_admin") == "on")
	}
	if err == nil {
		s.dispatchOutbox(nu.outboxID)
	}
	s.formResult(w, r, err, func(status int, msg string) { s.showUsers(w, status, u, sess, msg) },
		"users.html", "user-item", nu, "/admin/users")
}

// ---- cohort rosters (super admins and instructors) ----

// canVerifyCohortEmail reports whether u may mark this cohort's members'
// email addresses verified: super admins, the cohort's instructors and its
// org's admins. TAs view the roster but do not verify.
func (s *Server) canVerifyCohortEmail(c Cohort, u User) bool {
	if u.SuperAdmin {
		return true
	}
	var ok bool
	err := s.store.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM cohort_members WHERE cohort_id = ? AND user_id = ? AND role = 'instructor')
		OR EXISTS(SELECT 1 FROM org_admins WHERE org_id = ? AND user_id = ?)`, c.ID, u.ID, c.OrgID, u.ID).Scan(&ok)
	return err == nil && ok
}

// cohortForAdmin loads the cohort in the path and checks that u may view it.
func (s *Server) cohortForAdmin(w http.ResponseWriter, r *http.Request, u User) (Cohort, bool) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Cohort not found.")
		return Cohort{}, false
	}
	c, err := s.store.CohortByID(id)
	if err != nil {
		status, msg := userMessage(err)
		s.renderError(w, r, status, msg)
		return Cohort{}, false
	}
	return c, s.mayViewRoster(w, r, u, c)
}

// mayViewRoster reports whether u may view c's roster (super admins, the
// cohort's staff, and admins of its org), rendering the error when not.
func (s *Server) mayViewRoster(w http.ResponseWriter, r *http.Request, u User, c Cohort) bool {
	if !u.SuperAdmin {
		role, err := s.store.MemberRole(c.ID, u.ID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			status, msg := userMessage(err)
			s.renderError(w, r, status, msg)
			return false
		}
		if !cohortStaffRole(role) {
			var orgAdmin bool
			err = s.store.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM org_admins WHERE org_id = ? AND user_id = ?)`, c.OrgID, u.ID).Scan(&orgAdmin)
			if err != nil {
				status, msg := userMessage(err)
				s.renderError(w, r, status, msg)
				return false
			}
			if !orgAdmin {
				s.renderError(w, r, http.StatusForbidden, "Only instructors can view this roster.")
				return false
			}
		}
	}
	return true
}

// handleCohortByKey sends /cohort/{org}/{cohort} to the cohort's page, so
// apps that know a cohort by its directory key can link to it.
func (s *Server) handleCohortByKey(w http.ResponseWriter, r *http.Request, u User, _ Session) {
	c, err := s.store.CohortByKey(r.PathValue("org"), r.PathValue("cohort"))
	if err != nil {
		status, msg := userMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	if !s.mayViewRoster(w, r, u, c) {
		return
	}
	http.Redirect(w, r, "/cohorts/"+strconv.FormatInt(c.ID, 10), http.StatusSeeOther)
}

type membersData struct {
	Cohort       Cohort
	Members      []cohortRosterMember
	CSRF         string
	CanEdit      bool
	CanVerify    bool // may mark members' email verified (not TAs)
	Archived     bool
	Accepted     int
	NotConnected int
	Apps         []cohortApp
}

func (s *Server) members(c Cohort, sess Session) (membersData, error) {
	return s.cohortRosterData(c, sess.CSRF)
}

func (s *Server) showCohort(w http.ResponseWriter, status int, c Cohort, u User, sess Session, errMsg string) {
	md, err := s.members(c, sess)
	md.CanEdit = u.SuperAdmin
	md.CanVerify = s.canVerifyCohortEmail(c, u)
	if err != nil {
		status, errMsg = userMessage(err)
	}
	p := newPage(c.Name, u, sess, md)
	p.Error = errMsg
	s.render(w, status, "cohort.html", p)
}

func (s *Server) handleCohort(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	c, ok := s.cohortForAdmin(w, r, u)
	if !ok {
		return
	}
	s.showCohort(w, http.StatusOK, c, u, sess, "")
}

func (s *Server) membersResult(w http.ResponseWriter, r *http.Request, c Cohort, u User, sess Session, err error) {
	if err == nil && isHTMX(r) {
		md, lerr := s.members(c, sess)
		md.CanEdit = u.SuperAdmin
		md.CanVerify = s.canVerifyCohortEmail(c, u)
		if lerr == nil {
			s.execute(w, http.StatusOK, "cohort.html", "members", md)
			return
		}
		err = lerr
	}
	s.formResult(w, r, err, func(status int, msg string) { s.showCohort(w, status, c, u, sess, msg) },
		"", "", nil, "/cohorts/"+strconv.FormatInt(c.ID, 10))
}

// handleAddMember adds an existing user (by email) to the cohort, or creates
// the account first when a name and initial password are supplied.
func (s *Server) handleAddMember(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	if !u.SuperAdmin {
		s.renderError(w, r, http.StatusForbidden, "Only super admins can edit rosters.")
		return
	}
	c, ok := s.cohortForAdmin(w, r, u)
	if !ok {
		return
	}
	if s.cohortIsArchived(c.ID) {
		s.membersResult(w, r, c, u, sess, invalid("archived cohorts are read-only"))
		return
	}
	role := r.PostFormValue("role")
	err := validRole(role)
	var member User
	memberCreated := false
	if err == nil {
		member, err = s.store.UserByEmail(r.PostFormValue("email"))
		if errors.Is(err, ErrNotFound) {
			if r.PostFormValue("name") == "" {
				err = invalid("no account exists for that email; enter a name to send an invite")
			} else if r.PostFormValue("password") != "" {
				err = invalid("new members set their own password from the email invitation")
			} else {
				member, err = s.store.createInvitedMemberWithAudit(u.ID, r.PostFormValue("email"),
					r.PostFormValue("name"), c.ID, role, c.Name)
				memberCreated = err == nil
				if err == nil {
					s.dispatchOutbox(member.outboxID)
				}
			}
		}
	}
	if err == nil && !memberCreated {
		detail := member.Name + " <" + member.Email + "> set to " + role + " in " + c.Name
		err = s.store.SetMemberWithAudit(u.ID, c.ID, member.ID, role, detail)
	}
	s.membersResult(w, r, c, u, sess, err)
}

func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	if !u.SuperAdmin {
		s.renderError(w, r, http.StatusForbidden, "Only super admins can edit rosters.")
		return
	}
	c, ok := s.cohortForAdmin(w, r, u)
	if !ok {
		return
	}
	if s.cohortIsArchived(c.ID) {
		s.membersResult(w, r, c, u, sess, invalid("archived cohorts are read-only"))
		return
	}
	uid, ok := pathID(r, "uid")
	var err error = ErrNotFound
	if ok {
		member, memberErr := s.store.UserByID(uid)
		detail := "User removed from " + c.Name
		if memberErr == nil {
			detail = member.Name + " <" + member.Email + "> removed from " + c.Name
		}
		err = s.store.RemoveMemberWithAudit(u.ID, c.ID, uid, detail)
	}
	s.membersResult(w, r, c, u, sess, err)
}
