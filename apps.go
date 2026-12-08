package main

import "net/http"

type appItem struct {
	App  App
	CSRF string
}

func (s *Server) showApps(w http.ResponseWriter, status int, u User, sess Session, errMsg string, created map[string]any) {
	apps, err := s.store.listApps()
	if err != nil {
		status, errMsg = userMessage(err)
	}
	items := make([]appItem, 0, len(apps))
	for _, app := range apps {
		items = append(items, appItem{App: app, CSRF: sess.CSRF})
	}
	p := newPage("Apps", u, sess, map[string]any{"Apps": items, "Created": created})
	p.Error = errMsg
	s.render(w, status, "clients.html", p)
}

func (s *Server) handleApps(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	s.showApps(w, http.StatusOK, u, sess, "", nil)
}

func (s *Server) handleCreateApp(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	app, secret, err := s.store.createApp(u.ID, r.PostFormValue("name"), r.PostFormValue("redirect_uris"),
		r.PostFormValue("home_url"), r.PostFormValue("description"), r.PostFormValue("type") != "public")
	if err != nil {
		status, msg := userMessage(err)
		if isHTMX(r) {
			s.htmxError(w, status, msg)
			return
		}
		s.showApps(w, status, u, sess, msg, nil)
		return
	}
	created := map[string]any{"App": app, "Secret": secret, "Item": appItem{App: app, CSRF: sess.CSRF}}
	if isHTMX(r) {
		s.execute(w, http.StatusOK, "clients.html", "client-created", created)
		return
	}
	s.showApps(w, http.StatusCreated, u, sess, "", created)
}

func (s *Server) handleUpdateApp(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	app, err := s.store.updateApp(u.ID, r.PathValue("id"), r.PostFormValue("name"), r.PostFormValue("redirect_uris"),
		r.PostFormValue("home_url"), r.PostFormValue("description"), r.PostFormValue("disabled") == "on")
	s.formResult(w, r, err, func(status int, msg string) { s.showApps(w, status, u, sess, msg, nil) },
		"clients.html", "client-item", appItem{App: app, CSRF: sess.CSRF}, "/admin/clients")
}
