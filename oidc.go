package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Scopes understood by Keystone. "cohorts" adds the cohorts and super_admin claims.
var supportedScopes = []string{"openid", "profile", "email", "cohorts", "offline_access"}

func normalizeScope(raw string) string {
	var out []string
	for _, sc := range strings.Fields(raw) {
		if slices.Contains(supportedScopes, sc) && !slices.Contains(out, sc) {
			out = append(out, sc)
		}
	}
	return strings.Join(out, " ")
}

func hasScope(scope, want string) bool { return slices.Contains(strings.Fields(scope), want) }

// validRedirectURI requires https, except for loopback development URIs.
func validRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || u.Fragment != "" || u.User != nil {
		return invalid("redirect URI %q must be an absolute URL without a fragment", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
			return nil
		}
		return invalid("redirect URI %q: http is only allowed for localhost", raw)
	}
	return invalid("redirect URI %q must use https", raw)
}

// validPKCEValue checks RFC 7636 verifier/challenge syntax.
func validPKCEValue(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for _, c := range v {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~", c)) {
			return false
		}
	}
	return true
}

func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("write json: %v", err)
	}
}

func oauthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

func (s *Server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                s.issuer,
		"authorization_endpoint":                s.issuer + "/authorize",
		"token_endpoint":                        s.issuer + "/token",
		"userinfo_endpoint":                     s.issuer + "/userinfo",
		"introspection_endpoint":                s.issuer + "/introspect",
		"end_session_endpoint":                  s.issuer + "/end-session",
		"jwks_uri":                              s.issuer + "/jwks.json",
		"response_types_supported":              []string{"code"},
		"response_modes_supported":              []string{"query"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token", "client_credentials"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      supportedScopes,
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"code_challenge_methods_supported":      []string{"S256"},
		"claims_supported": []string{"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "azp",
			"name", "preferred_username", "github", "github_test", "email", "email_verified", "cohorts", "orgs", "super_admin"},
	})
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk(&s.key.PublicKey, s.kid)}})
}

// handleAuthorize implements the authorization code flow (RFC 6749 §4.1,
// OIDC Core §3.1.2) with PKCE (RFC 7636). Keystone serves first-party apps, so
// no consent screen is shown.
func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Malformed authorization request.")
		return
	}
	q := r.Form
	client, err := s.store.appByID(q.Get("client_id"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Unknown client_id.")
		return
	}
	if client.Disabled {
		if user, _, ok := s.currentSession(r); ok {
			if auditErr := s.auditAppAccessRefusal(&user.ID, client.ID, "application is disabled"); auditErr != nil {
				log.Printf("audit disabled application authorization refusal: %v", auditErr)
			}
		}
		s.renderError(w, r, http.StatusBadRequest, "Unknown client_id.")
		return
	}
	// Redirect only to the exact registered value, never to raw input.
	idx := slices.Index(client.RedirectURIs, q.Get("redirect_uri"))
	if idx < 0 {
		s.renderError(w, r, http.StatusBadRequest, "redirect_uri is not registered for this client.")
		return
	}
	redirectURI := client.RedirectURIs[idx]
	state := q.Get("state")
	callbackURL := func(params url.Values) string {
		u, _ := url.Parse(redirectURI)
		rq := u.Query()
		for k, v := range params {
			rq[k] = v
		}
		if state != "" {
			rq.Set("state", state)
		}
		u.RawQuery = rq.Encode()
		return u.String()
	}
	reply := func(params url.Values) {
		http.Redirect(w, r, callbackURL(params), http.StatusFound)
	}
	fail := func(code, desc string) {
		reply(url.Values{"error": {code}, "error_description": {desc}})
	}

	if q.Get("response_type") != "code" {
		fail("unsupported_response_type", "only response_type=code is supported")
		return
	}
	if q.Get("request") != "" || q.Get("request_uri") != "" {
		fail("request_not_supported", "request objects are not supported")
		return
	}
	challenge := q.Get("code_challenge")
	if challenge != "" {
		if q.Get("code_challenge_method") != "S256" {
			fail("invalid_request", "code_challenge_method must be S256")
			return
		}
		if !validPKCEValue(challenge) {
			fail("invalid_request", "malformed code_challenge")
			return
		}
	} else if !client.Confidential() {
		fail("invalid_request", "public clients must use PKCE (S256)")
		return
	}
	nonce := q.Get("nonce")
	if len(nonce) > 512 {
		fail("invalid_request", "nonce is too long")
		return
	}
	scope := normalizeScope(q.Get("scope"))

	u, sess, ok := s.currentSession(r)
	if !ok {
		if hasScope(q.Get("prompt"), "none") {
			fail("login_required", "the user is not logged in")
			return
		}
		next := "/authorize?" + q.Encode()
		http.Redirect(w, r, "/login?next="+url.QueryEscape(next), http.StatusFound)
		return
	}
	if u.ForcePasswordChange {
		http.Redirect(w, r, "/account/password", http.StatusFound)
		return
	}
	allowed, reason, accessErr := s.store.checkAppAccess(s.store.db, u.ID, client.ID)
	if accessErr == nil && !allowed && reason == incompleteProfileReason {
		if hasScope(q.Get("prompt"), "none") {
			fail("interaction_required", "profile completion is required")
			return
		}
		http.Redirect(w, r, "/profile?next="+url.QueryEscape("/authorize?"+q.Encode()), http.StatusFound)
		return
	}
	if accessErr != nil || !allowed {
		if accessErr != nil {
			log.Printf("check application access: %v", accessErr)
			reason = "Unable to verify application access."
		}
		if auditErr := s.auditAppAccessRefusal(&u.ID, client.ID, reason); auditErr != nil {
			log.Printf("audit application access refusal: %v", auditErr)
			s.renderError(w, r, http.StatusInternalServerError, "Could not verify application access.")
			return
		}
		s.render(w, http.StatusForbidden, "no_access.html", pageData{
			Title: "Access not granted", User: &u, CSRF: sess.CSRF,
			Data: struct {
				AppName string
				Reason  string
				BackURL string
			}{AppName: client.Name, Reason: reason, BackURL: callbackURL(url.Values{
				"error": {"access_denied"}, "error_description": {"The user is not authorized to access this application."},
			})},
		})
		return
	}
	now := time.Now()
	code, err := s.store.createAuthCode(AuthCode{
		ClientID: client.ID, UserID: u.ID, RedirectURI: redirectURI, Scope: scope, Nonce: nonce,
		CodeChallenge: challenge, AuthTime: sess.AuthTime, ExpiresAt: now.Add(authCodeTTL).Unix(),
	}, sess.token)
	if err != nil {
		log.Printf("create auth code: %v", err)
		fail("server_error", "could not issue authorization code")
		return
	}
	reply(url.Values{"code": {code}})
}

func (s *Server) auditAppAccessRefusal(actor *int64, clientID, reason string) error {
	return s.store.RecordAuditWithDetail(actor, "app_access_denied", "client", clientID, reason)
}

// authenticateClient supports client_secret_basic, client_secret_post and
// public clients ("none"). It writes an error response when it returns false.
func clientCredentials(w http.ResponseWriter, r *http.Request) (string, string, bool, bool) {
	id, secret, basic := r.BasicAuth()
	if basic {
		var err1, err2 error
		id, err1 = url.QueryUnescape(id)
		secret, err2 = url.QueryUnescape(secret)
		if err1 != nil || err2 != nil || r.PostForm.Get("client_secret") != "" ||
			(r.PostForm.Get("client_id") != "" && r.PostForm.Get("client_id") != id) {
			oauthError(w, http.StatusBadRequest, "invalid_request", "conflicting client authentication")
			return "", "", false, false
		}
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	return id, secret, basic, true
}

func (s *Server) authenticateClient(w http.ResponseWriter, r *http.Request) (Client, bool) {
	id, secret, basic, ok := clientCredentials(w, r)
	if !ok {
		return Client{}, false
	}
	app, err := s.store.appByID(id)
	client := app.Client
	ok = err == nil && !app.Disabled
	if err == nil && app.Disabled && app.Confidential() &&
		subtle.ConstantTimeCompare([]byte(hashToken(secret)), []byte(app.SecretHash)) == 1 {
		if auditErr := s.auditAppAccessRefusal(nil, app.ID, "application is disabled"); auditErr != nil {
			log.Printf("audit disabled application client-auth refusal: %v", auditErr)
		}
	}
	if ok && client.Confidential() {
		ok = subtle.ConstantTimeCompare([]byte(hashToken(secret)), []byte(client.SecretHash)) == 1
	} else if ok && secret != "" {
		ok = false
	}
	if !ok {
		if basic {
			w.Header().Set("WWW-Authenticate", `Basic realm="keystone"`)
		}
		oauthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return Client{}, false
	}
	return client, true
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "malformed request body")
		return
	}
	if r.PostForm.Get("grant_type") == "client_credentials" {
		s.issueClientCredentials(w, r)
		return
	}
	client, ok := s.authenticateClient(w, r)
	if !ok {
		return
	}
	f := r.PostForm
	switch f.Get("grant_type") {
	case "authorization_code", "refresh_token":
		kind := f.Get("grant_type")
		raw := f.Get("code")
		if kind == "refresh_token" {
			raw = f.Get("refresh_token")
		}
		grant, err := s.store.exchangeGrant(kind, raw, client.ID, f.Get("redirect_uri"), f.Get("code_verifier"))
		if errors.Is(err, ErrNotFound) {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "invalid, expired or already used grant")
			return
		}
		if err != nil {
			log.Printf("exchange grant: %v", err)
			oauthError(w, http.StatusInternalServerError, "server_error", "could not issue tokens")
			return
		}
		s.issueUserTokens(w, client, grant)
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "unsupported grant_type")
	}
}

func (s *Server) issueUserTokens(w http.ResponseWriter, client Client, grant exchangedGrant) {
	now, user, scope, nonce, authTime := grant.IssuedAt, grant.User, grant.Scope, grant.Nonce, grant.AuthTime
	resp := map[string]any{"token_type": "Bearer", "expires_in": int(accessTokenTTL.Seconds()), "scope": scope}
	if grant.Refresh != "" {
		resp["refresh_token"] = grant.Refresh
	}
	var err error
	if hasScope(scope, "openid") {
		var claims map[string]any
		claims, err = s.userClaims(user, scope)
		if err == nil {
			claims["iss"] = s.issuer
			claims["aud"] = client.ID
			claims["azp"] = client.ID
			claims["iat"] = now.Unix()
			claims["exp"] = now.Add(idTokenTTL).Unix()
			claims["auth_time"] = authTime
			if nonce != "" {
				claims["nonce"] = nonce
			}
			resp["id_token"], err = signJWT(s.key, s.kid, claims)
		}
	}
	if err != nil {
		log.Printf("issue tokens: %v", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "could not issue tokens")
		return
	}
	resp["access_token"] = grant.Access
	writeJSON(w, http.StatusOK, resp)
}

// CohortClaim describes one cohort membership in ID tokens and userinfo.
type CohortClaim struct {
	Org      string `json:"org"`
	Cohort   string `json:"cohort"`
	Name     string `json:"name"`
	Role     string `json:"role"`
	Archived bool   `json:"archived,omitempty"`
}

// userClaims returns the standard and Keystone claims released for scope.
func (s *Server) userClaims(u User, scope string) (map[string]any, error) {
	c := map[string]any{"sub": strconv.FormatInt(u.ID, 10)}
	if hasScope(scope, "profile") {
		c["name"] = u.Name
		c["preferred_username"] = u.Email
		c["github"] = u.GitHub
		if u.TestGitHub() {
			c["github_test"] = true // a test identity: apps must not call GitHub for it
		}
	}
	if hasScope(scope, "email") {
		c["email"] = u.Email
		c["email_verified"] = u.EmailVerifiedAt != nil
	}
	if hasScope(scope, "cohorts") {
		ms, err := s.store.Memberships(u.ID)
		if err != nil {
			return nil, err
		}
		cohorts := []CohortClaim{}
		for _, m := range ms {
			cohorts = append(cohorts, CohortClaim{Org: m.OrgSlug, Cohort: m.Slug, Name: m.Name, Role: m.Role, Archived: m.Archived})
		}
		c["cohorts"] = cohorts
		orgs, err := s.store.OrgAdminClaims(u.ID)
		if err != nil {
			return nil, err
		}
		c["orgs"] = orgs
		c["super_admin"] = u.SuperAdmin
	}
	return c, nil
}

// bearerChallenge builds an RFC 6750 WWW-Authenticate value.
func bearerChallenge(params string) string { return "Bearer" + " " + params }

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func (s *Server) handleUserinfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	unauthorized := func(code, desc string, status int) {
		w.Header().Set("WWW-Authenticate", bearerChallenge(`error="`+code+`", error_description="`+desc+`"`))
		oauthError(w, status, code, desc)
	}
	raw := bearerToken(r)
	if raw == "" {
		w.Header().Set("WWW-Authenticate", bearerChallenge(`realm="keystone"`))
		oauthError(w, http.StatusUnauthorized, "invalid_request", "missing bearer token")
		return
	}
	t, err := s.store.LookupToken(raw, "access")
	if err != nil {
		unauthorized("invalid_token", "the access token is invalid or expired", http.StatusUnauthorized)
		return
	}
	if t.UserID == 0 || !hasScope(t.Scope, "openid") {
		unauthorized("insufficient_scope", "the openid scope is required", http.StatusForbidden)
		return
	}
	allowed, _, err := s.store.checkAppAccess(s.store.db, t.UserID, t.ClientID)
	if err != nil || !allowed {
		unauthorized("invalid_token", "access is no longer permitted", http.StatusUnauthorized)
		return
	}
	u, err := s.store.UserByID(t.UserID)
	if err != nil {
		unauthorized("invalid_token", "the user no longer exists", http.StatusUnauthorized)
		return
	}
	claims, err := s.userClaims(u, t.Scope)
	if err != nil {
		log.Printf("userinfo: %v", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "could not load claims")
		return
	}
	writeJSON(w, http.StatusOK, claims)
}

// handleIntrospect implements RFC 7662 for confidential clients (e.g. apps
// validating access tokens presented by users or services).
func (s *Server) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "malformed request body")
		return
	}
	client, ok := s.authenticateClient(w, r)
	if !ok {
		return
	}
	if !client.Confidential() {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "introspection requires a confidential client")
		return
	}
	raw := r.PostForm.Get("token")
	t, err := s.introspectionToken(raw)
	if err == nil && t.Kind == "refresh" && t.ClientID != client.ID {
		err = ErrNotFound // refresh tokens are only visible to their owner
	}
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			log.Printf("introspect: %v", err)
		}
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	denied, reason := false, ""
	if t.UserID != 0 {
		allowed, message, accessErr := s.store.checkAppAccess(s.store.db, t.UserID, t.ClientID)
		denied, reason = !allowed, message
		if accessErr != nil {
			log.Printf("check application access during introspection: %v", accessErr)
			denied, reason = true, "Unable to verify application access."
		}
	} else {
		var disabled bool
		if err := s.store.db.QueryRow(`SELECT disabled_at IS NOT NULL FROM clients WHERE id = ?`, t.ClientID).Scan(&disabled); err != nil {
			log.Printf("check service-token client during introspection: %v", err)
			denied, reason = true, "Unable to verify application status."
		} else if disabled {
			denied, reason = true, "This application is disabled."
		}
	}
	if denied {
		if auditErr := s.auditAppAccessRefusal(nil, t.ClientID, reason); auditErr != nil {
			log.Printf("audit application access refusal during introspection: %v", auditErr)
			oauthError(w, http.StatusInternalServerError, "server_error", "could not record access refusal")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	resp := map[string]any{
		"active": true, "iss": s.issuer, "client_id": t.ClientID, "scope": t.Scope,
		"iat": t.IssuedAt, "exp": t.ExpiresAt, "token_type": "Bearer",
	}
	if t.Kind == "refresh" {
		resp["token_type"] = "refresh_token"
	}
	if t.UserID != 0 {
		resp["sub"] = strconv.FormatInt(t.UserID, 10)
	} else {
		resp["sub"] = t.ClientID
	}
	if t.Audience != "" {
		resp["aud"] = t.Audience
	}
	writeJSON(w, http.StatusOK, resp)
}

// introspectionToken loads a still-live token without filtering disabled
// clients or users, so those access refusals can be audited below. The public
// introspection result remains inactive in either case.
func (s *Server) introspectionToken(raw string) (Token, error) {
	var t Token
	var uid sql.NullInt64
	err := s.store.db.QueryRow(`SELECT kind, client_id, user_id, scope, audience, auth_time, issued_at, expires_at
		FROM tokens WHERE token_hash = ? AND kind IN ('access', 'refresh') AND expires_at > ?`,
		hashToken(raw), s.store.now().Unix()).
		Scan(&t.Kind, &t.ClientID, &uid, &t.Scope, &t.Audience, &t.AuthTime, &t.IssuedAt, &t.ExpiresAt)
	t.UserID = uid.Int64
	return t, notFound(err)
}
