package main

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type activityPageData struct {
	Events       []AuditEvent
	Page         int
	PreviousPage int
	NextPage     int
	HasPrevious  bool
	HasNext      bool
	Person       string
	Cohort       string
	App          string
	Action       string
	Users        []User
	Cohorts      []Cohort
	Apps         []App
	PreviousURL  string
	NextURL      string
}

func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	person, cohort := r.URL.Query().Get("person"), r.URL.Query().Get("cohort")
	app, action := strings.TrimSpace(r.URL.Query().Get("app")), strings.TrimSpace(r.URL.Query().Get("action"))
	for _, id := range []string{person, cohort} {
		if id != "" {
			n, err := strconv.ParseInt(id, 10, 64)
			if err != nil || n <= 0 {
				s.renderError(w, r, http.StatusUnprocessableEntity, "Invalid activity filter.")
				return
			}
		}
	}
	if len(app) > 200 || len(action) > 200 {
		s.renderError(w, r, http.StatusUnprocessableEntity, "Invalid activity filter.")
		return
	}
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	if page > 1_000_000 {
		page = 1_000_000
	}
	const pageSize = 100
	events, err := s.store.listFilteredAuditEvents(pageSize+1, (page-1)*pageSize, person, cohort, app, action)
	if err != nil {
		status, msg := userMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	hasNext := len(events) > pageSize
	if hasNext {
		events = events[:pageSize]
	}
	users, err := s.store.ListUsers()
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Unable to load activity filters.")
		return
	}
	rows, err := s.store.db.Query(`SELECT ` + cohortCols + ` FROM cohorts c JOIN orgs o ON o.id = c.org_id ORDER BY o.name, c.name`)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Unable to load activity filters.")
		return
	}
	var cohorts []Cohort
	for rows.Next() {
		item, err := scanCohort(rows)
		if err != nil {
			rows.Close()
			s.renderError(w, r, http.StatusInternalServerError, "Unable to load activity filters.")
			return
		}
		cohorts = append(cohorts, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Unable to load activity filters.")
		return
	}
	apps, err := s.store.listApps()
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Unable to load activity filters.")
		return
	}
	pageURL := func(n int) string {
		query := url.Values{"person": {person}, "cohort": {cohort}, "app": {app}, "action": {action}, "page": {strconv.Itoa(n)}}
		return "/admin/activity?" + query.Encode()
	}
	data := activityPageData{
		Events: events, Page: page, PreviousPage: page - 1, NextPage: page + 1,
		HasPrevious: page > 1, HasNext: hasNext,
		Person: person, Cohort: cohort, App: app, Action: action,
		Users: users, Cohorts: cohorts, Apps: apps, PreviousURL: pageURL(page - 1), NextURL: pageURL(page + 1),
	}
	s.render(w, http.StatusOK, "activity.html", newPage("Activity", u, sess, data))
}
