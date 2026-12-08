package main

import (
	"net/http"
	"strconv"
)

type activityPageData struct {
	Events       []AuditEvent
	Page         int
	PreviousPage int
	NextPage     int
	HasPrevious  bool
	HasNext      bool
}

func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	if page > 1_000_000 {
		page = 1_000_000
	}
	events, hasNext, err := s.store.ListAuditEventsPage(page)
	if err != nil {
		status, msg := userMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	data := activityPageData{
		Events: events, Page: page, PreviousPage: page - 1, NextPage: page + 1,
		HasPrevious: page > 1, HasNext: hasNext,
	}
	s.render(w, http.StatusOK, "activity.html", newPage("Activity", u, sess, data))
}
