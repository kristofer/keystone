package main

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

type cohortRosterMember struct {
	Member
	Status               string
	StatusBeforeDisabled string
	LastLogin            string
}

type cohortApp struct {
	ID      string
	Name    string
	Granted bool
}

func (s *Server) cohortIsArchived(cohortID int64) bool {
	var archived bool
	if err := s.store.db.QueryRow(`SELECT archived_at IS NOT NULL FROM cohorts WHERE id = ?`, cohortID).Scan(&archived); err != nil {
		return true
	}
	return archived
}

func (s *Server) cohortRosterData(c Cohort, csrf string) (membersData, error) {
	d := membersData{Cohort: c, CSRF: csrf}
	if err := s.store.db.QueryRow(`SELECT archived_at IS NOT NULL FROM cohorts WHERE id = ?`, c.ID).Scan(&d.Archived); err != nil {
		return d, notFound(err)
	}
	rows, err := s.store.db.Query(`SELECT u.id, u.email, u.name, u.super_admin, u.password_hash,
		u.status, COALESCE(u.status_before_disabled, ''), u.email_verified_at, u.force_password_change, u.last_login_at,
		u.login_history_known, u.github, u.github_id, m.role
		FROM cohort_members m JOIN users u ON u.id = m.user_id
		WHERE m.cohort_id = ? ORDER BY m.role, u.email`, c.ID)
	if err != nil {
		return d, err
	}
	for rows.Next() {
		var m cohortRosterMember
		if err := rows.Scan(&m.ID, &m.Email, &m.Name, &m.SuperAdmin, &m.PasswordHash,
			&m.Status, &m.StatusBeforeDisabled, &m.EmailVerifiedAt, &m.ForcePasswordChange, &m.LastLoginAt,
			&m.LoginHistoryKnown, &m.GitHub, &m.GitHubID, &m.Role); err != nil {
			rows.Close()
			return d, err
		}
		m.LastLogin = "Never"
		if m.LastLoginAt != nil {
			m.LastLogin = time.Unix(*m.LastLoginAt, 0).UTC().Format("2006-01-02 15:04 UTC")
		} else if !m.LoginHistoryKnown {
			m.LastLogin = "Unknown"
		}
		if m.Status != "invited" && !(m.Status == "disabled" && m.StatusBeforeDisabled == "invited") {
			d.Accepted++
		}
		if !s.store.testGitHub.connected(m.GitHub, m.GitHubID) {
			d.NotConnected++
		}
		d.Members = append(d.Members, m)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return d, err
	}
	if err := rows.Close(); err != nil {
		return d, err
	}
	apps, err := s.store.db.Query(`SELECT c.id, c.name,
		EXISTS(SELECT 1 FROM app_grants g WHERE g.client_id = c.id
			AND g.subject_type = 'cohort' AND g.subject_id = ?)
		FROM clients c ORDER BY c.name`, c.ID)
	if err != nil {
		return d, err
	}
	defer apps.Close()
	for apps.Next() {
		var app cohortApp
		if err := apps.Scan(&app.ID, &app.Name, &app.Granted); err != nil {
			return d, err
		}
		d.Apps = append(d.Apps, app)
	}
	return d, apps.Err()
}

func (s *Server) handleCohortMemberRole(w http.ResponseWriter, r *http.Request, u User, sess Session) {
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
	if !ok {
		s.membersResult(w, r, c, u, sess, ErrNotFound)
		return
	}
	member, err := s.store.Member(c.ID, uid)
	if err == nil {
		role := r.PostFormValue("role")
		err = validRole(role)
		if err == nil {
			err = s.store.SetMemberWithAudit(u.ID, c.ID, uid, role,
				member.Name+" <"+member.Email+"> set to "+role+" in "+c.Name)
		}
	}
	s.membersResult(w, r, c, u, sess, err)
}

func (s *Server) handleCohortMembersBulk(w http.ResponseWriter, r *http.Request, u User, sess Session) {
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
	action := r.PostFormValue("action")
	ids := r.PostForm["member_id"]
	if len(ids) == 0 || len(ids) > 500 {
		s.membersResult(w, r, c, u, sess, invalid("select between 1 and 500 members"))
		return
	}
	if action != "role" && action != "invite" && action != "remove" {
		s.membersResult(w, r, c, u, sess, invalid("select a valid bulk action"))
		return
	}
	if action == "role" {
		if err := validRole(r.PostFormValue("role")); err != nil {
			s.membersResult(w, r, c, u, sess, err)
			return
		}
	}
	if action == "remove" && r.PostFormValue("confirm") != "on" {
		s.membersResult(w, r, c, u, sess, invalid("confirm selected members will lose this cohort's app access"))
		return
	}
	members := make([]Member, 0, len(ids))
	seen := make(map[int64]bool, len(ids))
	for _, rawID := range ids {
		id, err := strconv.ParseInt(rawID, 10, 64)
		if err != nil || id <= 0 || seen[id] {
			s.membersResult(w, r, c, u, sess, invalid("selected members are invalid"))
			return
		}
		seen[id] = true
		member, err := s.store.Member(c.ID, id)
		if err != nil {
			s.membersResult(w, r, c, u, sess, err)
			return
		}
		if action == "invite" {
			person, err := s.store.UserByID(member.ID)
			if err != nil {
				s.membersResult(w, r, c, u, sess, err)
				return
			}
			if person.Status != "invited" {
				s.membersResult(w, r, c, u, sess, invalid("only invited members can be sent an invite"))
				return
			}
		}
		members = append(members, member)
	}
	for _, member := range members {
		var err error
		switch action {
		case "role":
			role := r.PostFormValue("role")
			err = s.store.SetMemberWithAudit(u.ID, c.ID, member.ID, role,
				member.Name+" <"+member.Email+"> set to "+role+" in "+c.Name)
		case "invite":
			var person User
			person, err = s.store.UserByID(member.ID)
			if err == nil {
				_, err = s.queueActionEmail(person, "invite")
			}
			if err == nil {
				err = s.store.addUserAudit(u.ID, member.ID, "user_invite_resend_requested")
			}
		case "remove":
			err = s.store.RemoveMemberWithAudit(u.ID, c.ID, member.ID,
				member.Name+" <"+member.Email+"> removed from "+c.Name)
		}
		if err != nil {
			s.membersResult(w, r, c, u, sess, err)
			return
		}
	}
	s.membersResult(w, r, c, u, sess, nil)
}

func (s *Server) handleCohortMemberSuggestions(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	if !u.SuperAdmin {
		s.renderError(w, r, http.StatusForbidden, "Only super admins can search for roster members.")
		return
	}
	c, ok := s.cohortForAdmin(w, r, u)
	if !ok {
		return
	}
	if s.cohortIsArchived(c.ID) {
		s.execute(w, http.StatusOK, "cohort.html", "member-suggestions", map[string]any{
			"Suggestions": nil, "ShowName": false, "Email": "",
		})
		return
	}
	query := r.URL.Query().Get("q")
	if query == "" {
		query = r.URL.Query().Get("email")
	}
	query = strings.TrimSpace(query)
	if len(query) > 254 {
		query = query[:254]
	}
	var suggestions []User
	var existing bool
	if query != "" {
		email, normalizeErr := normalizeEmail(query)
		if normalizeErr == nil {
			err := s.store.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM users
				WHERE email = ? AND status != 'disabled')`, email).Scan(&existing)
			if err != nil {
				s.renderError(w, r, http.StatusInternalServerError, "Unable to search members.")
				return
			}
		}
		rows, err := s.store.db.Query(`SELECT id, email, name FROM users
			WHERE status != 'disabled' AND (email LIKE ? OR name LIKE ?)
			ORDER BY email LIMIT 8`, "%"+query+"%", "%"+query+"%")
		if err != nil {
			s.renderError(w, r, http.StatusInternalServerError, "Unable to search members.")
			return
		}
		for rows.Next() {
			var person User
			if err := rows.Scan(&person.ID, &person.Email, &person.Name); err != nil {
				rows.Close()
				s.renderError(w, r, http.StatusInternalServerError, "Unable to search members.")
				return
			}
			suggestions = append(suggestions, person)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			s.renderError(w, r, http.StatusInternalServerError, "Unable to search members.")
			return
		}
		rows.Close()
	}
	s.execute(w, http.StatusOK, "cohort.html", "member-suggestions", map[string]any{
		"Suggestions": suggestions, "ShowName": query != "" && !existing, "Email": query,
	})
}

func (s *Server) handleCohortAppGrant(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	if !u.SuperAdmin {
		s.renderError(w, r, http.StatusForbidden, "Only super admins can change app access.")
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
	grant := r.PostFormValue("action") == "grant"
	if !grant && r.PostFormValue("action") != "revoke" {
		s.membersResult(w, r, c, u, sess, invalid("select grant or revoke"))
		return
	}
	if !grant && r.PostFormValue("confirm") != "on" {
		s.membersResult(w, r, c, u, sess, invalid("confirm cohort members will lose access to this app"))
		return
	}
	clientID := strings.TrimSpace(r.PostFormValue("client_id"))
	if clientID == "" || len(clientID) > 128 {
		s.membersResult(w, r, c, u, sess, invalid("select a valid app"))
		return
	}
	err := s.store.changeAppGrant(u.ID, clientID, "cohort", strconv.FormatInt(c.ID, 10), grant)
	s.membersResult(w, r, c, u, sess, err)
}
