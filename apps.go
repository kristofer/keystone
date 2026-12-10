package main

import (
	"errors"
	"net/http"
	"net/url"
)

type appItem struct {
	App  App
	CSRF string
}

// APIScopeCatalog lists the API scopes a super admin can grant, for templates.
func (appItem) APIScopeCatalog() []apiScope { return apiScopes }

type appSecretNotice struct {
	App          App
	Secret       string
	CSRF         string
	Issuer       string
	DiscoveryURL string
	RedirectURL  string
	Rotated      bool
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

func (s *Server) secretNotice(app App, secret string, sess Session, rotated bool) appSecretNotice {
	redirectURL := ""
	if len(app.RedirectURIs) > 0 {
		redirectURL = app.RedirectURIs[0]
	}
	return appSecretNotice{
		App: app, Secret: secret, CSRF: sess.CSRF, Issuer: s.issuer,
		DiscoveryURL: s.issuer + "/.well-known/openid-configuration",
		RedirectURL:  redirectURL, Rotated: rotated,
	}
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
	notice := s.secretNotice(app, secret, sess, false)
	created := map[string]any{
		"App": app, "Secret": secret, "Item": appItem{App: app, CSRF: sess.CSRF},
		"Setup": notice,
	}
	w.Header().Set("Cache-Control", "no-store")
	if isHTMX(r) {
		s.execute(w, http.StatusOK, "clients.html", "client-created", created)
		return
	}
	s.showApps(w, http.StatusCreated, u, sess, "", created)
}

func (s *Server) handleAppSetupDone(w http.ResponseWriter, r *http.Request, _ User, _ Session) {
	if r.PostFormValue("saved") != "on" {
		status, msg := http.StatusUnprocessableEntity, "Confirm that you saved the client secret before leaving setup."
		if isHTMX(r) {
			s.htmxError(w, status, msg)
			return
		}
		u, sess, ok := s.currentSession(r)
		if !ok {
			s.renderError(w, r, http.StatusUnauthorized, "Please sign in.")
			return
		}
		s.showApps(w, status, u, sess, msg, nil)
		return
	}
	if _, err := s.store.appByID(r.PathValue("id")); err != nil {
		status, msg := userMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", "/admin/clients")
		w.WriteHeader(http.StatusOK)
		return
	}
	http.Redirect(w, r, "/admin/clients", http.StatusSeeOther)
}

func (s *Server) handleRotateAppSecret(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	if r.PostFormValue("confirm") != "on" {
		status, msg := http.StatusUnprocessableEntity, "Confirm that the old secret stops working immediately before rotating it."
		if isHTMX(r) {
			s.htmxError(w, status, msg)
			return
		}
		s.showApps(w, status, u, sess, msg, nil)
		return
	}
	app, secret, err := s.store.rotateAppSecret(u.ID, r.PathValue("id"))
	if err != nil {
		status, msg := userMessage(err)
		if isHTMX(r) {
			s.htmxError(w, status, msg)
			return
		}
		s.showApps(w, status, u, sess, msg, nil)
		return
	}
	notice := s.secretNotice(app, secret, sess, true)
	w.Header().Set("Cache-Control", "no-store")
	if isHTMX(r) {
		s.execute(w, http.StatusOK, "clients.html", "client-secret-rotated", notice)
		return
	}
	s.showApps(w, http.StatusOK, u, sess, "", map[string]any{"Setup": notice})
}

func (s *Server) handleUpdateApp(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	app, err := s.store.updateApp(u.ID, r.PathValue("id"), r.PostFormValue("name"), r.PostFormValue("redirect_uris"),
		r.PostFormValue("home_url"), r.PostFormValue("description"), r.PostFormValue("disabled") == "on",
		r.PostFormValue("post_logout_redirect_uris"))
	s.formResult(w, r, err, func(status int, msg string) { s.showApps(w, status, u, sess, msg, nil) },
		"clients.html", "client-item", appItem{App: app, CSRF: sess.CSRF}, "/admin/clients")
}

// handleSetAppAPIScopes replaces the API scopes a confidential app may request
// with client_credentials (POST /admin/clients/{id}/scopes, one "scope" field
// per checked box).
func (s *Server) handleSetAppAPIScopes(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	id := r.PathValue("id")
	err := r.ParseForm()
	if err == nil {
		err = s.store.setAppAPIScopes(u.ID, id, r.PostForm["scope"])
	}
	var app App
	if err == nil {
		app, err = s.store.appByID(id)
	}
	if errors.Is(err, ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "App not found.")
		return
	}
	s.formResult(w, r, err, func(status int, msg string) { s.showApps(w, status, u, sess, msg, nil) },
		"clients.html", "client-item", appItem{App: app, CSRF: sess.CSRF}, "/admin/clients")
}

func appAccessPath(id string) string {
	return "/admin/clients/" + url.PathEscape(id) + "/access"
}

func (s *Server) showAppAccess(w http.ResponseWriter, r *http.Request, u User, sess Session, status int, msg string, check *accessCheck) {
	d, err := s.store.appAccess(r.PathValue("id"), sess.CSRF)
	if err != nil {
		status, msg = userMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	d.Check = check
	p := newPage("App access", u, sess, d)
	p.Error = msg
	s.render(w, status, "app_access.html", p)
}

func (s *Server) handleAppAccess(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	s.showAppAccess(w, r, u, sess, http.StatusOK, "", nil)
}

func (s *Server) appGrantResult(w http.ResponseWriter, r *http.Request, u User, sess Session, grant bool) {
	id := r.PathValue("id")
	err := s.store.changeAppGrant(u.ID, id, r.PostFormValue("subject_type"), r.PostFormValue("subject_id"), grant)
	if err == nil && isHTMX(r) {
		var d appAccessData
		d, err = s.store.appAccess(id, sess.CSRF)
		if err == nil {
			s.execute(w, http.StatusOK, "app_access.html", "access", d)
			return
		}
	}
	if errors.Is(err, ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "App not found.")
		return
	}
	s.formResult(w, r, err, func(status int, msg string) {
		s.showAppAccess(w, r, u, sess, status, msg, nil)
	}, "", "", nil, appAccessPath(id))
}

func (s *Server) handleGrantAppAccess(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	s.appGrantResult(w, r, u, sess, true)
}

func (s *Server) handleRevokeAppAccess(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	s.appGrantResult(w, r, u, sess, false)
}

func (s *Server) handleCheckAppAccess(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	id := r.PathValue("id")
	_, err := s.store.appByID(id)
	if err != nil {
		status, msg := userMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	person, err := s.store.UserByEmail(r.PostFormValue("email"))
	if errors.Is(err, ErrNotFound) {
		err = invalid("no person exists for that email")
	}
	var result *accessCheck
	if err == nil {
		var allowed bool
		var reason string
		allowed, reason, err = s.store.checkAppAccess(s.store.db, person.ID, id)
		if err == nil {
			result = &accessCheck{Email: person.Email, Allowed: allowed, Reason: reason}
		}
	}
	if err != nil {
		status, msg := userMessage(err)
		if isHTMX(r) {
			s.htmxError(w, status, msg)
		} else {
			s.showAppAccess(w, r, u, sess, status, msg, nil)
		}
		return
	}
	if isHTMX(r) {
		s.execute(w, http.StatusOK, "app_access.html", "check-result", result)
		return
	}
	s.showAppAccess(w, r, u, sess, http.StatusOK, "", result)
}
