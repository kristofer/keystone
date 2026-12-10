package main

import (
	"net/http"
	"strings"
)

type cohortListItem struct {
	ID       int64
	Name     string
	Org      string
	Students int
	Admins   int
	Invited  int
	Apps     int
	Archived bool
}

func (s *Server) handleCohortList(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	archived := r.URL.Query().Get("archived") == "1"
	rows, err := s.store.db.Query(`SELECT c.id, c.name, o.name, c.archived_at IS NOT NULL,
		(SELECT count(*) FROM cohort_members m WHERE m.cohort_id = c.id AND m.role = 'student'),
		(SELECT count(*) FROM cohort_members m WHERE m.cohort_id = c.id AND m.role = 'instructor'),
		(SELECT count(*) FROM cohort_members m JOIN users u ON u.id = m.user_id WHERE m.cohort_id = c.id AND u.status = 'invited'),
		(SELECT count(*) FROM app_grants g WHERE g.subject_type = 'cohort' AND g.subject_id = c.id)
		FROM cohorts c JOIN orgs o ON o.id = c.org_id
		WHERE (? OR c.archived_at IS NULL) AND (instr(lower(c.name), lower(?)) > 0 OR instr(lower(o.name), lower(?)) > 0)
		ORDER BY o.name COLLATE NOCASE, c.name COLLATE NOCASE`, archived, q, q)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Unable to load cohorts.")
		return
	}
	defer rows.Close()
	var cohorts []cohortListItem
	for rows.Next() {
		var c cohortListItem
		if err := rows.Scan(&c.ID, &c.Name, &c.Org, &c.Archived, &c.Students, &c.Admins, &c.Invited, &c.Apps); err != nil {
			s.renderError(w, r, http.StatusInternalServerError, "Unable to load cohorts.")
			return
		}
		cohorts = append(cohorts, c)
	}
	if rows.Err() != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Unable to load cohorts.")
		return
	}
	s.render(w, http.StatusOK, "cohort_list.html", newPage("Cohorts", u, sess, map[string]any{
		"Cohorts": cohorts, "Query": q, "Archived": archived,
	}))
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	users, err := s.store.ListUsers()
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Unable to load settings.")
		return
	}
	var admins []User
	for _, user := range users {
		if user.SuperAdmin {
			admins = append(admins, user)
		}
	}
	s.render(w, http.StatusOK, "settings.html", newPage("Settings", u, sess, map[string]any{
		"Issuer": s.issuer, "Discovery": s.issuer + "/.well-known/openid-configuration",
		"KeyID": s.kid, "GitHubConfigured": s.github.clientID != "" && s.github.clientSecret != "", "Admins": admins,
	}))
}
