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
	s.render(w, http.StatusOK, "login.html", pageData{Title: "Sign in", Data: map[string]string{"Next": next}})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.PostFormValue("next"))
	email := r.PostFormValue("email")
	u, err := s.store.Authenticate(email, r.PostFormValue("password"))
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			log.Printf("login: %v", err)
		}
		s.render(w, http.StatusUnauthorized, "login.html", pageData{
			Title: "Sign in", Error: "Invalid email or password.",
			Data: map[string]string{"Next": next, "Email": email},
		})
		return
	}
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.store.DeleteSession(c.Value)
	}
	raw, _, err := s.store.CreateSession(u.ID, sessionTTL)
	if err != nil {
		status, msg := userMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	s.setSessionCookie(w, raw, int(sessionTTL.Seconds()))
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

// ---- dashboard ----

func (s *Server) dashboard(w http.ResponseWriter, status int, u User, sess Session, errMsg, flash string) {
	ms, err := s.store.Memberships(u.ID)
	if err != nil {
		status, errMsg = userMessage(err)
	}
	p := newPage("Dashboard", u, sess, map[string]any{"Memberships": ms})
	p.Error, p.Flash = errMsg, flash
	s.render(w, status, "dashboard.html", p)
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	s.dashboard(w, http.StatusOK, u, sess, "", "")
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
	org, err := s.store.CreateOrg(r.PostFormValue("slug"), r.PostFormValue("name"))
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
	p := newPage(org.Name, u, sess, map[string]any{"Org": org, "Cohorts": cohorts})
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
	c, err := s.store.CreateCohort(id, r.PostFormValue("slug"), r.PostFormValue("name"))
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
	s.showUsers(w, http.StatusOK, u, sess, "")
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	nu, err := s.store.CreateUser(r.PostFormValue("email"), r.PostFormValue("name"), r.PostFormValue("password"),
		r.PostFormValue("super_admin") == "on")
	s.formResult(w, r, err, func(status int, msg string) { s.showUsers(w, status, u, sess, msg) },
		"users.html", "user-item", nu, "/admin/users")
}

// ---- super admin: OAuth clients ----

func (s *Server) showClients(w http.ResponseWriter, status int, u User, sess Session, errMsg string, created map[string]any) {
	clients, err := s.store.ListClients()
	if err != nil {
		status, errMsg = userMessage(err)
	}
	p := newPage("OAuth clients", u, sess, map[string]any{"Clients": clients, "Created": created})
	p.Error = errMsg
	s.render(w, status, "clients.html", p)
}

func (s *Server) handleClients(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	s.showClients(w, http.StatusOK, u, sess, "", nil)
}

func (s *Server) handleCreateClient(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	c, secret, err := s.store.CreateClient(r.PostFormValue("name"), r.PostFormValue("redirect_uris"),
		r.PostFormValue("type") != "public")
	if err != nil {
		status, msg := userMessage(err)
		if isHTMX(r) {
			s.htmxError(w, status, msg)
			return
		}
		s.showClients(w, status, u, sess, msg, nil)
		return
	}
	// The secret is shown exactly once, so render instead of redirecting.
	created := map[string]any{"Client": c, "Secret": secret}
	if isHTMX(r) {
		s.execute(w, http.StatusOK, "clients.html", "client-created", created)
		return
	}
	s.showClients(w, http.StatusCreated, u, sess, "", created)
}

// ---- cohort administration (super admins and cohort admins) ----

// cohortForAdmin loads the cohort in the path and checks that u may manage it.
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
	if !u.SuperAdmin {
		role, err := s.store.MemberRole(c.ID, u.ID)
		if err != nil || role != RoleAdmin {
			s.renderError(w, r, http.StatusForbidden, "Only cohort admins can manage this cohort.")
			return Cohort{}, false
		}
	}
	return c, true
}

type membersData struct {
	Cohort  Cohort
	Members []Member
	CSRF    string
}

func (s *Server) members(c Cohort, sess Session) (membersData, error) {
	ms, err := s.store.ListMembers(c.ID)
	return membersData{Cohort: c, Members: ms, CSRF: sess.CSRF}, err
}

func (s *Server) showCohort(w http.ResponseWriter, status int, c Cohort, u User, sess Session, errMsg string) {
	md, err := s.members(c, sess)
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
	c, ok := s.cohortForAdmin(w, r, u)
	if !ok {
		return
	}
	role := r.PostFormValue("role")
	err := validRole(role)
	var member User
	if err == nil {
		member, err = s.store.UserByEmail(r.PostFormValue("email"))
		if errors.Is(err, ErrNotFound) {
			if r.PostFormValue("name") == "" && r.PostFormValue("password") == "" {
				err = invalid("no account exists for that email; enter a name and initial password to create one")
			} else {
				member, err = s.store.CreateUser(r.PostFormValue("email"), r.PostFormValue("name"), r.PostFormValue("password"), false)
			}
		}
	}
	if err == nil {
		err = s.store.SetMember(c.ID, member.ID, role)
	}
	s.membersResult(w, r, c, u, sess, err)
}

func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	c, ok := s.cohortForAdmin(w, r, u)
	if !ok {
		return
	}
	uid, ok := pathID(r, "uid")
	var err error = ErrNotFound
	if ok {
		err = s.store.RemoveMember(c.ID, uid)
	}
	s.membersResult(w, r, c, u, sess, err)
}
