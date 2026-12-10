package main

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

type orgSettingsData struct {
	Org             Org
	Locked          bool
	Archived        []Cohort
	Admins          []User
	AvailableAdmins []User
	CSRF            string
	// Public sign-up: the chosen cohort (0 = off), the org's active cohorts
	// to choose from, and the public link when it is on.
	SignupCohortID int64
	SignupCohorts  []Cohort
	SignupURL      string
}

func (s *Server) orgSettings(id int64, sess Session) (orgSettingsData, error) {
	var d orgSettingsData
	d.CSRF = sess.CSRF
	var locked int
	err := s.store.db.QueryRow(`SELECT id, slug, name, EXISTS(SELECT 1 FROM cohorts WHERE org_id = orgs.id)
		FROM orgs WHERE id = ?`, id).Scan(&d.Org.ID, &d.Org.Slug, &d.Org.Name, &locked)
	if err != nil {
		return d, notFound(err)
	}
	d.Locked = locked != 0
	d.Admins, err = s.store.OrgAdmins(id)
	if err != nil {
		return d, err
	}
	d.AvailableAdmins, err = s.store.AvailableOrgAdminUsers(id)
	if err != nil {
		return d, err
	}
	if d.SignupCohortID, err = s.store.orgSignupCohort(id); err != nil {
		return d, err
	}
	active, err := s.store.db.Query(`SELECT id, slug, name FROM cohorts WHERE org_id = ? AND archived_at IS NULL ORDER BY name`, id)
	if err != nil {
		return d, err
	}
	for active.Next() {
		var c Cohort
		if err := active.Scan(&c.ID, &c.Slug, &c.Name); err != nil {
			active.Close()
			return d, err
		}
		d.SignupCohorts = append(d.SignupCohorts, c)
	}
	active.Close()
	if err := active.Err(); err != nil {
		return d, err
	}
	if d.SignupCohortID != 0 {
		d.SignupURL = s.issuer + "/signup/" + d.Org.Slug
	}
	rows, err := s.store.db.Query(`SELECT id, slug, name FROM cohorts WHERE org_id = ? AND archived_at IS NOT NULL ORDER BY name`, id)
	if err != nil {
		return d, err
	}
	defer rows.Close()
	for rows.Next() {
		var c Cohort
		if err := rows.Scan(&c.ID, &c.Slug, &c.Name); err != nil {
			return d, err
		}
		d.Archived = append(d.Archived, c)
	}
	return d, rows.Err()
}

func (s *Server) showOrgSettings(w http.ResponseWriter, r *http.Request, u User, sess Session, status int, msg string) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Organization not found.")
		return
	}
	d, err := s.orgSettings(id, sess)
	if err != nil {
		status, msg := userMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	p := newPage("Organization settings", u, sess, d)
	p.Error = msg
	s.render(w, status, "org-settings.html", p)
}

func (s *Server) handleOrgSettings(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	s.showOrgSettings(w, r, u, sess, http.StatusOK, "")
}

func (s *Server) updateOrg(id, actor int64, slug, name string) error {
	slug = strings.TrimSpace(slug)
	if err := validSlug(slug); err != nil {
		return err
	}
	name, err := validName(name)
	if err != nil {
		return err
	}
	tx, err := s.store.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var oldSlug, oldName string
	var locked int
	err = tx.QueryRow(`SELECT slug, name, EXISTS(SELECT 1 FROM cohorts WHERE org_id = orgs.id)
		FROM orgs WHERE id = ?`, id).Scan(&oldSlug, &oldName, &locked)
	if err != nil {
		return notFound(err)
	}
	if locked != 0 && slug != oldSlug {
		return invalid("organization slug cannot be changed after a cohort exists")
	}
	if oldSlug != slug || oldName != name {
		if _, err = tx.Exec(`UPDATE orgs SET slug = ?, name = ? WHERE id = ?`, slug, name, id); isUnique(err) {
			return ErrConflict
		} else if err != nil {
			return err
		}
		if err = recordAudit(tx, &actor, "org_updated", "org", strconv.FormatInt(id, 10)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Server) handleUpdateOrg(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Organization not found.")
		return
	}
	err := s.updateOrg(id, u.ID, r.PostFormValue("slug"), r.PostFormValue("name"))
	if err == nil && isHTMX(r) {
		var d orgSettingsData
		d, err = s.orgSettings(id, sess)
		if err == nil {
			s.execute(w, http.StatusOK, "org-settings.html", "org-settings", d)
			return
		}
	}
	s.formResult(w, r, err, func(status int, msg string) { s.showOrgSettings(w, r, u, sess, status, msg) },
		"", "", nil, "/admin/orgs/"+strconv.FormatInt(id, 10)+"/settings")
}

// handleSetOrgSignup turns public sign-up on or off (POST /admin/orgs/{id}/signup).
func (s *Server) handleSetOrgSignup(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Organization not found.")
		return
	}
	var cohortID int64
	var err error
	if raw := r.PostFormValue("cohort_id"); raw != "" {
		if cohortID, err = strconv.ParseInt(raw, 10, 64); err != nil || cohortID <= 0 {
			err = invalid("choose an active cohort of this organization")
		}
	}
	if err == nil {
		err = s.store.setOrgSignupCohort(u.ID, id, cohortID)
	}
	if errors.Is(err, ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Organization not found.")
		return
	}
	if err == nil && isHTMX(r) {
		var d orgSettingsData
		d, err = s.orgSettings(id, sess)
		if err == nil {
			s.execute(w, http.StatusOK, "org-settings.html", "org-settings", d)
			return
		}
	}
	s.formResult(w, r, err, func(status int, msg string) { s.showOrgSettings(w, r, u, sess, status, msg) },
		"", "", nil, "/admin/orgs/"+strconv.FormatInt(id, 10)+"/settings")
}

type cohortSettingsData struct {
	Cohort   Cohort
	Archived bool
	CSRF     string
}

func (s *Server) cohortSettings(id int64, sess Session) (cohortSettingsData, error) {
	var d cohortSettingsData
	d.CSRF = sess.CSRF
	var archived sql.NullInt64
	err := s.store.db.QueryRow(`SELECT c.id, c.org_id, o.slug, o.name, c.slug, c.name, c.archived_at
		FROM cohorts c JOIN orgs o ON o.id = c.org_id WHERE c.id = ?`, id).
		Scan(&d.Cohort.ID, &d.Cohort.OrgID, &d.Cohort.OrgSlug, &d.Cohort.OrgName, &d.Cohort.Slug, &d.Cohort.Name, &archived)
	d.Archived = archived.Valid
	return d, notFound(err)
}

func (s *Server) showCohortSettings(w http.ResponseWriter, r *http.Request, u User, sess Session, status int, msg string) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Cohort not found.")
		return
	}
	d, err := s.cohortSettings(id, sess)
	if err != nil {
		status, msg := userMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	p := newPage("Cohort settings", u, sess, d)
	p.Error = msg
	s.render(w, status, "cohort-settings.html", p)
}

func (s *Server) handleCohortSettings(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	s.showCohortSettings(w, r, u, sess, http.StatusOK, "")
}

func (s *Server) updateCohort(id, actor int64, name string, archived *bool) error {
	var err error
	if archived == nil {
		name, err = validName(name)
		if err != nil {
			return err
		}
	}
	tx, err := s.store.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var oldName string
	var oldArchived sql.NullInt64
	if err := tx.QueryRow(`SELECT name, archived_at FROM cohorts WHERE id = ?`, id).Scan(&oldName, &oldArchived); err != nil {
		return notFound(err)
	}
	action := ""
	switch {
	case archived == nil && name != oldName:
		_, err = tx.Exec(`UPDATE cohorts SET name = ? WHERE id = ?`, name, id)
		action = "cohort_updated"
	case archived != nil && *archived && !oldArchived.Valid:
		_, err = tx.Exec(`UPDATE cohorts SET archived_at = ? WHERE id = ?`, s.store.now().Unix(), id)
		action = "cohort_archived"
	case archived != nil && !*archived && oldArchived.Valid:
		_, err = tx.Exec(`UPDATE cohorts SET archived_at = NULL WHERE id = ?`, id)
		action = "cohort_unarchived"
	}
	if err != nil {
		return err
	}
	if action != "" {
		if err = recordAudit(tx, &actor, action, "cohort", strconv.FormatInt(id, 10)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Server) cohortManagementResult(w http.ResponseWriter, r *http.Request, u User, sess Session, archived *bool) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Cohort not found.")
		return
	}
	err := s.updateCohort(id, u.ID, r.PostFormValue("name"), archived)
	if err == nil && isHTMX(r) {
		var d cohortSettingsData
		d, err = s.cohortSettings(id, sess)
		if err == nil {
			s.execute(w, http.StatusOK, "cohort-settings.html", "cohort-settings", d)
			return
		}
	}
	if errors.Is(err, ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Cohort not found.")
		return
	}
	s.formResult(w, r, err, func(status int, msg string) { s.showCohortSettings(w, r, u, sess, status, msg) },
		"", "", nil, "/admin/cohorts/"+strconv.FormatInt(id, 10)+"/settings")
}

func (s *Server) handleUpdateCohort(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	s.cohortManagementResult(w, r, u, sess, nil)
}

func (s *Server) handleArchiveCohort(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	archived := true
	s.cohortManagementResult(w, r, u, sess, &archived)
}

func (s *Server) handleUnarchiveCohort(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	archived := false
	s.cohortManagementResult(w, r, u, sess, &archived)
}
