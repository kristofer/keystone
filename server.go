package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed templates static
var assets embed.FS

const (
	sessionCookie   = "keystone_session"
	sessionTTL      = 7 * 24 * time.Hour
	authCodeTTL     = 5 * time.Minute
	accessTokenTTL  = time.Hour
	refreshTokenTTL = 30 * 24 * time.Hour
	idTokenTTL      = time.Hour
)

// Server is the Keystone HTTP application: OIDC provider plus admin UI.
type Server struct {
	store       *Store
	issuer      string
	key         *rsa.PrivateKey
	kid         string
	pages       map[string]*template.Template
	secure      bool
	handler     http.Handler
	smtp        smtpConfig
	mailJobs    chan int64
	mailMu      sync.Mutex
	mailIDs     map[int64]bool
	mailOnce    sync.Once
	rateLimiter *RateLimiter
	github      githubConfig
}

// NewServer wires routes for an issuer such as "https://id.zipcode.rocks".
func NewServer(store *Store, issuer string) (*Server, error) {
	issuer = strings.TrimRight(issuer, "/")
	u, err := url.Parse(issuer)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("issuer must be an absolute http(s) URL without query or fragment")
	}
	key, kid, err := store.SigningKey()
	if err != nil {
		return nil, err
	}
	s := &Server{store: store, issuer: issuer, key: key, kid: kid, secure: u.Scheme == "https",
		pages: map[string]*template.Template{}, smtp: smtpConfigFromEnv(),
		mailJobs: make(chan int64, 64), mailIDs: map[int64]bool{}, rateLimiter: NewRateLimiter(), github: githubConfigFromEnv()}
	pages, err := fs.Glob(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	for _, p := range pages {
		name := strings.TrimPrefix(p, "templates/")
		if name == "layout.html" {
			continue
		}
		t, err := template.ParseFS(assets, "templates/layout.html", p)
		if err != nil {
			return nil, err
		}
		s.pages[name] = t
	}
	s.routes()
	return s, nil
}

// allowBrowserAttempt responds with an error before any authentication or
// email side effects. Invalid accounts still consume an IP budget.
func (s *Server) allowBrowserAttempt(w http.ResponseWriter, r *http.Request, kind RateLimitKind, email, page, title string, data map[string]string) bool {
	account := strings.TrimSpace(email)
	if account == "" || len(account) > 320 {
		account = fmt.Sprintf("\x00%x", sha256.Sum256([]byte(strings.ToLower(account))))
	}
	allowed, retry := s.rateLimiter.Allow(kind, r.RemoteAddr, account)
	if allowed {
		return true
	}
	status, message := http.StatusBadRequest, "Invalid request."
	if retry > 0 {
		status, message = http.StatusTooManyRequests, "Too many attempts. Please try again later."
		seconds := int64((retry-1)/time.Second) + 1
		w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
	}
	if isHTMX(r) {
		s.htmxError(w, status, message)
	} else {
		s.render(w, status, page, pageData{Title: title, Error: message, Data: data})
	}
	return false
}

func (s *Server) startEmailDeliveryWorker() {
	s.mailOnce.Do(func() { go s.emailDeliveryWorker() })
}

func (s *Server) routes() {
	m := http.NewServeMux()
	static, _ := fs.Sub(assets, "static")
	m.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))

	// OpenID Connect / OAuth 2.0
	m.HandleFunc("GET /.well-known/openid-configuration", s.handleDiscovery)
	m.HandleFunc("GET /jwks.json", s.handleJWKS)
	m.HandleFunc("/authorize", s.handleAuthorize)
	m.HandleFunc("POST /token", s.handleToken)
	m.HandleFunc("/userinfo", s.handleUserinfo)
	m.HandleFunc("POST /introspect", s.handleIntrospect)
	// Directory API for apps holding a directory.read service token.
	m.HandleFunc("GET /api/v1/cohorts", s.requireServiceToken(directoryAudience, directoryScope, s.handleDirectoryCohorts))
	m.HandleFunc("GET /api/v1/cohorts/{org}/{cohort}/members", s.requireServiceToken(directoryAudience, directoryScope, s.handleDirectoryMembers))
	m.HandleFunc("GET /api/v1/changes", s.requireServiceToken(directoryAudience, directoryScope, s.handleDirectoryChanges))

	// Browser UI
	m.HandleFunc("GET /login", s.handleLoginForm)
	m.HandleFunc("POST /login", s.handleLogin)
	m.HandleFunc("POST /login/github", s.handleGitHubLoginStart)
	m.HandleFunc("GET /signup/{org}", s.handleSignupForm)
	m.HandleFunc("POST /signup/{org}", s.handleSignup)
	m.HandleFunc("GET /forgot-password", s.handleForgotPasswordForm)
	m.HandleFunc("POST /forgot-password", s.handleForgotPassword)
	m.HandleFunc("GET /set-password", s.handleSetPasswordForm)
	m.HandleFunc("POST /set-password", s.handleSetPassword)
	m.HandleFunc("POST /set-password/github", s.handleInviteGitHubStart)
	m.HandleFunc("POST /logout", s.requireLogin(s.handleLogout))
	m.HandleFunc("GET /end-session", s.handleEndSession)
	m.HandleFunc("POST /end-session", s.handleEndSession)
	m.HandleFunc("GET /{$}", s.requireLogin(s.handleDashboard))
	m.HandleFunc("POST /account/password", s.requireLogin(s.handleChangePassword))
	m.HandleFunc("POST /account/logout-everywhere", s.requireLogin(s.handleLogoutEverywhere))
	m.HandleFunc("GET /account/password", s.requireLogin(s.handlePasswordForm))
	m.HandleFunc("GET /profile", s.requireLogin(s.handleProfile))
	m.HandleFunc("POST /profile", s.requireLogin(s.handleUpdateProfile))
	m.HandleFunc("POST /github/connect", s.requireLogin(s.handleGitHubConnect))
	m.HandleFunc("GET /github/callback", s.handleGitHubCallback)
	m.HandleFunc("POST /admin/users/{id}/github/disconnect", s.requireSuperAdmin(s.handleGitHubDisconnect))
	m.HandleFunc("POST /admin/users/{id}/github/test-identity", s.requireSuperAdmin(s.handleAssignTestGitHub))

	m.HandleFunc("GET /admin/orgs", s.requireSuperAdmin(s.handleOrgs))
	m.HandleFunc("POST /admin/orgs", s.requireSuperAdmin(s.handleCreateOrg))
	m.HandleFunc("GET /admin/orgs/{id}", s.requireSuperAdmin(s.handleOrg))
	m.HandleFunc("POST /admin/orgs/{id}/cohorts", s.requireSuperAdmin(s.handleCreateCohort))
	m.HandleFunc("POST /admin/orgs/{id}/admins", s.requireSuperAdmin(s.handleAddOrgAdmin))
	m.HandleFunc("POST /admin/orgs/{id}/admins/{uid}/remove", s.requireSuperAdmin(s.handleRemoveOrgAdmin))
	m.HandleFunc("GET /admin/users", s.requireSuperAdmin(s.handleUsers))
	m.HandleFunc("GET /admin/cohorts", s.requireSuperAdmin(s.handleCohortList))
	m.HandleFunc("GET /admin/settings", s.requireSuperAdmin(s.handleSettings))
	m.HandleFunc("POST /admin/users", s.requireSuperAdmin(s.handleCreateUser))
	m.HandleFunc("POST /admin/users/{id}/invite", s.requireSuperAdmin(s.handleResendInvite))
	m.HandleFunc("POST /admin/users/{id}/reset", s.requireSuperAdmin(s.handleAdminReset))
	m.HandleFunc("POST /admin/users/{id}/temporary-password", s.requireSuperAdmin(s.handleTemporaryPassword))
	m.HandleFunc("POST /admin/users/{id}/password", s.requireSuperAdmin(s.handleAdminSetPassword))
	m.HandleFunc("POST /admin/users/{id}/verify-email", s.requireSuperAdmin(s.handleAdminVerifyEmail))
	m.HandleFunc("GET /admin/settings/email", s.requireSuperAdmin(s.handleEmailSettings))
	m.HandleFunc("POST /admin/settings/email/test", s.requireSuperAdmin(s.handleSendTestEmail))
	m.HandleFunc("POST /admin/settings/email/outbox/{id}/resend", s.requireSuperAdmin(s.handleResendOutbox))
	m.HandleFunc("GET /admin/users/{id}", s.requireSuperAdmin(s.handleUser))
	m.HandleFunc("POST /admin/users/{id}/edit", s.requireSuperAdmin(s.handleUpdateUser))
	m.HandleFunc("POST /admin/users/{id}/disable", s.requireSuperAdmin(s.handleDisableUser))
	m.HandleFunc("POST /admin/users/{id}/enable", s.requireSuperAdmin(s.handleEnableUser))
	m.HandleFunc("POST /admin/users/{id}/delete", s.requireSuperAdmin(s.handleDeleteUser))
	m.HandleFunc("POST /admin/users/{id}/orgs", s.requireSuperAdmin(s.handleAddUserOrgAdmin))
	m.HandleFunc("POST /admin/users/{id}/orgs/{orgID}/remove", s.requireSuperAdmin(s.handleRemoveUserOrgAdmin))
	m.HandleFunc("POST /admin/users/{id}/cohorts", s.requireSuperAdmin(s.handleAddPersonCohort))
	m.HandleFunc("POST /admin/users/{id}/cohorts/{cohortID}/remove", s.requireSuperAdmin(s.handleRemovePersonCohort))
	m.HandleFunc("POST /admin/users/{id}/sign-out-everywhere", s.requireSuperAdmin(s.handleSignOutPersonEverywhere))
	m.HandleFunc("POST /admin/users/{id}/super-admin", s.requireSuperAdmin(s.handleSetPersonSuperAdmin))
	m.HandleFunc("GET /admin/clients", s.requireSuperAdmin(s.handleApps))
	m.HandleFunc("POST /admin/clients", s.requireSuperAdmin(s.handleCreateApp))
	m.HandleFunc("POST /admin/clients/{id}", s.requireSuperAdmin(s.handleUpdateApp))
	m.HandleFunc("POST /admin/clients/{id}/secret", s.requireSuperAdmin(s.handleRotateAppSecret))
	m.HandleFunc("POST /admin/clients/{id}/scopes", s.requireSuperAdmin(s.handleSetAppAPIScopes))
	m.HandleFunc("POST /admin/clients/{id}/setup-done", s.requireSuperAdmin(s.handleAppSetupDone))
	m.HandleFunc("GET /admin/clients/{id}/access", s.requireSuperAdmin(s.handleAppAccess))
	m.HandleFunc("POST /admin/clients/{id}/access/grants", s.requireSuperAdmin(s.handleGrantAppAccess))
	m.HandleFunc("POST /admin/clients/{id}/access/revoke", s.requireSuperAdmin(s.handleRevokeAppAccess))
	m.HandleFunc("POST /admin/clients/{id}/access/check", s.requireSuperAdmin(s.handleCheckAppAccess))
	m.HandleFunc("GET /admin/orgs/{id}/settings", s.requireSuperAdmin(s.handleOrgSettings))
	m.HandleFunc("POST /admin/orgs/{id}/settings", s.requireSuperAdmin(s.handleUpdateOrg))
	m.HandleFunc("POST /admin/orgs/{id}/signup", s.requireSuperAdmin(s.handleSetOrgSignup))
	m.HandleFunc("GET /admin/cohorts/{id}/settings", s.requireSuperAdmin(s.handleCohortSettings))
	m.HandleFunc("POST /admin/cohorts/{id}/settings", s.requireSuperAdmin(s.handleUpdateCohort))
	m.HandleFunc("POST /admin/cohorts/{id}/archive", s.requireSuperAdmin(s.handleArchiveCohort))
	m.HandleFunc("POST /admin/cohorts/{id}/unarchive", s.requireSuperAdmin(s.handleUnarchiveCohort))
	m.HandleFunc("GET /admin/activity", s.requireSuperAdmin(s.handleActivity))

	m.HandleFunc("GET /cohorts/{id}", s.requireLogin(s.handleCohort))
	m.HandleFunc("GET /cohort/{org}/{cohort}", s.requireLogin(s.handleCohortByKey))
	m.HandleFunc("POST /cohorts/{id}/members", s.requireLogin(s.handleAddMember))
	m.HandleFunc("POST /cohorts/{id}/members/{uid}/remove", s.requireLogin(s.handleRemoveMember))
	m.HandleFunc("POST /cohorts/{id}/members/{uid}/verify-email", s.requireLogin(s.handleCohortVerifyEmail))
	m.HandleFunc("POST /cohorts/{id}/members/{uid}/role", s.requireSuperAdmin(s.handleCohortMemberRole))
	m.HandleFunc("POST /cohorts/{id}/members/bulk", s.requireSuperAdmin(s.handleCohortMembersBulk))
	m.HandleFunc("GET /cohorts/{id}/member-suggestions", s.requireSuperAdmin(s.handleCohortMemberSuggestions))
	m.HandleFunc("POST /cohorts/{id}/apps", s.requireSuperAdmin(s.handleCohortAppGrant))
	m.HandleFunc("GET /cohorts/{id}/import", s.requireSuperAdmin(s.handleCSVImport))
	m.HandleFunc("POST /cohorts/{id}/import/preview", s.csvImportLimit(s.requireSuperAdmin(s.handleCSVPreview)))
	m.HandleFunc("POST /cohorts/{id}/import/confirm", s.csvImportLimit(s.requireSuperAdmin(s.handleCSVConfirm)))
	m.HandleFunc("GET /cohorts/{id}/import/results", s.requireSuperAdmin(s.handleCSVResults))
	// Reject cross-origin browser form posts (including login CSRF) using
	// Sec-Fetch-Site/Origin. OAuth endpoints are designed to be called from
	// other origins and authenticate requests themselves.
	cop := http.NewCrossOriginProtection()
	for _, p := range []string{"/authorize", "POST /token", "/userinfo", "POST /introspect"} {
		cop.AddInsecureBypassPattern(p)
	}
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.renderError(w, r, http.StatusForbidden, "Cross-origin request blocked.")
	}))
	s.handler = cop.Handler(m)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	s.handler.ServeHTTP(w, r)
}

// ---- sessions and authorization ----

type authedHandler func(w http.ResponseWriter, r *http.Request, u User, sess Session)

func (s *Server) currentSession(r *http.Request) (User, Session, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return User{}, Session{}, false
	}
	sess, err := s.store.SessionByToken(c.Value)
	if err != nil {
		return User{}, Session{}, false
	}
	sess.token = c.Value
	u, err := s.store.UserByID(sess.UserID)
	if err != nil {
		return User{}, Session{}, false
	}
	return u, sess, true
}

func (s *Server) setSessionCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode,
	})
}

func isHTMX(r *http.Request) bool { return r.Header.Get("HX-Request") == "true" }

// requireLogin redirects anonymous users to the login page and enforces a
// per-session CSRF token on every state-changing request.
func (s *Server) requireLogin(h authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, sess, ok := s.currentSession(r)
		if !ok {
			next := "/"
			if r.Method == http.MethodGet {
				next = r.URL.RequestURI()
			}
			target := "/login?next=" + url.QueryEscape(next)
			if isHTMX(r) {
				w.Header().Set("HX-Redirect", target)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		if u.ForcePasswordChange && r.URL.Path != "/account/password" && !(r.URL.Path == "/logout" && r.Method == http.MethodPost) {
			if isHTMX(r) {
				w.Header().Set("HX-Redirect", "/account/password")
				w.WriteHeader(http.StatusUnauthorized)
			} else {
				http.Redirect(w, r, "/account/password", http.StatusSeeOther)
			}
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			token := r.Header.Get("X-CSRF-Token")
			if token == "" {
				token = r.PostFormValue("csrf")
			}
			if subtle.ConstantTimeCompare([]byte(token), []byte(sess.CSRF)) != 1 {
				s.renderError(w, r, http.StatusForbidden, "Invalid or missing CSRF token. Reload the page and try again.")
				return
			}
		}
		h(w, r, u, sess)
	}
}

func (s *Server) requireSuperAdmin(h authedHandler) http.HandlerFunc {
	return s.requireLogin(func(w http.ResponseWriter, r *http.Request, u User, sess Session) {
		if !u.SuperAdmin {
			s.renderError(w, r, http.StatusForbidden, "Only super admins can access this page.")
			return
		}
		h(w, r, u, sess)
	})
}

// ---- rendering ----

type pageData struct {
	Title string
	User  *User
	CSRF  string
	Error string
	Flash string
	Data  any
}

func newPage(title string, u User, sess Session, data any) pageData {
	return pageData{Title: title, User: &u, CSRF: sess.CSRF, Data: data}
}

func (s *Server) execute(w http.ResponseWriter, status int, page, name string, data any) {
	t, ok := s.pages[page]
	if !ok {
		log.Printf("missing template %s", page)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	err := t.ExecuteTemplate(&buf, name, data)
	if err == nil && name != "layout" {
		// Fragments are HTMX success responses: clear any earlier form error.
		err = t.ExecuteTemplate(&buf, "clear-error", nil)
	}
	if err != nil {
		log.Printf("render %s/%s: %v", page, name, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

func (s *Server) render(w http.ResponseWriter, status int, page string, data pageData) {
	s.execute(w, status, page, "layout", data)
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if isHTMX(r) {
		s.htmxError(w, status, msg)
		return
	}
	data := pageData{Title: http.StatusText(status), Error: msg}
	if u, sess, ok := s.currentSession(r); ok {
		data.User, data.CSRF = &u, sess.CSRF
	}
	s.render(w, status, "error.html", data)
}

// htmxError swaps msg into the page's #form-error region.
func (s *Server) htmxError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("HX-Retarget", "#form-error")
	w.Header().Set("HX-Reswap", "innerHTML")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if status < 400 {
		status = http.StatusUnprocessableEntity
	}
	w.WriteHeader(status)
	w.Write([]byte(template.HTMLEscapeString(msg)))
}

// userMessage converts a store error into a status and a message that is
// safe to display; unexpected errors are logged and hidden.
func userMessage(err error) (int, string) {
	var ve *ValidationError
	switch {
	case errors.As(err, &ve):
		return http.StatusUnprocessableEntity, ve.Msg
	case errors.Is(err, ErrConflict):
		return http.StatusUnprocessableEntity, "That already exists."
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "Not found."
	default:
		log.Printf("internal error: %v", err)
		return http.StatusInternalServerError, "Something went wrong. Please try again."
	}
}

// safeNext only allows local, path-absolute redirect targets.
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") {
		return "/"
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "/"
	}
	// Rebuild from the parsed path and query so only a local path is returned.
	local := (&url.URL{Path: u.Path, RawPath: u.RawPath, RawQuery: u.RawQuery}).String()
	if !strings.HasPrefix(local, "/") || strings.HasPrefix(local, "//") {
		return "/"
	}
	return local
}
