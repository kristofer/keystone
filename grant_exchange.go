package main

import (
	"crypto/subtle"
	"database/sql"
	"log"
	"net/http"
	"time"
)

type exchangedGrant struct {
	User     User
	Scope    string
	Nonce    string
	AuthTime int64
	Access   string
	Refresh  string
	IssuedAt time.Time
}

// exchangeGrant consumes the grant and issues both tokens in one write
// transaction, serialized with disablement and credential revocation.
func (s *Store) exchangeGrant(kind, raw, clientID, redirect, verifier string) (exchangedGrant, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return exchangedGrant{}, err
	}
	defer tx.Rollback()
	g, err := s.exchangeGrantTx(tx, kind, raw, clientID, redirect, verifier)
	if err != nil && err != ErrNotFound {
		return exchangedGrant{}, err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return exchangedGrant{}, commitErr
	}
	return g, err
}

func (s *Store) exchangeGrantTx(tx *sql.Tx, kind, raw, clientID, redirect, verifier string) (exchangedGrant, error) {
	var g exchangedGrant
	var uid, expires int64
	var grantClient, grantRedirect, challenge string
	var err error
	if kind == "authorization_code" {
		err = tx.QueryRow(`DELETE FROM auth_codes WHERE code_hash = ?
			AND EXISTS (SELECT 1 FROM users WHERE id = auth_codes.user_id AND status = 'active')
			AND EXISTS (SELECT 1 FROM clients WHERE id = auth_codes.client_id AND disabled_at IS NULL)
			RETURNING client_id, user_id, redirect_uri, scope, nonce, code_challenge, auth_time, expires_at`, hashToken(raw)).
			Scan(&grantClient, &uid, &grantRedirect, &g.Scope, &g.Nonce, &challenge, &g.AuthTime, &expires)
	} else {
		err = tx.QueryRow(`DELETE FROM tokens WHERE token_hash = ? AND kind = 'refresh' AND client_id = ?
			AND EXISTS (SELECT 1 FROM users WHERE id = tokens.user_id AND status = 'active')
			AND EXISTS (SELECT 1 FROM clients WHERE id = tokens.client_id AND disabled_at IS NULL)
			RETURNING client_id, user_id, scope, auth_time, expires_at`, hashToken(raw), clientID).
			Scan(&grantClient, &uid, &g.Scope, &g.AuthTime, &expires)
	}
	if err != nil {
		return exchangedGrant{}, notFound(err)
	}
	invalidGrant := expires <= s.now().Unix() || grantClient != clientID
	if kind == "authorization_code" {
		invalidGrant = invalidGrant || grantRedirect != redirect ||
			(challenge != "" && (!validPKCEValue(verifier) || subtle.ConstantTimeCompare([]byte(s256(verifier)), []byte(challenge)) != 1)) ||
			(challenge == "" && verifier != "")
	}
	if invalidGrant {
		// The caller commits invalid submissions to preserve one-time use.
		return exchangedGrant{}, ErrNotFound
	}
	g.User, err = scanUser(tx.QueryRow(`SELECT `+userCols+` FROM users WHERE id = ? AND status = 'active'`, uid))
	if err != nil {
		return exchangedGrant{}, err
	}
	allowed, reason, accessErr := s.checkAppAccess(tx, uid, clientID)
	if accessErr != nil || !allowed {
		if accessErr != nil {
			log.Printf("check application access during grant exchange: %v", accessErr)
			reason = "Unable to verify application access."
		}
		if err := recordAuditWithDetail(tx, &uid, "app_access_denied", "client", clientID, reason); err != nil {
			return exchangedGrant{}, err
		}
		// Commit the consumed grant and refusal audit together. A later grant
		// cannot make this already-refused code or refresh token usable again.
		return exchangedGrant{}, ErrNotFound
	}
	g.IssuedAt = time.Now()
	g.Access, err = issueGrantToken(tx, Token{Kind: "access", ClientID: clientID, UserID: uid, Scope: g.Scope,
		AuthTime: g.AuthTime, IssuedAt: g.IssuedAt.Unix(), ExpiresAt: g.IssuedAt.Add(accessTokenTTL).Unix()})
	if err == nil && hasScope(g.Scope, "offline_access") {
		g.Refresh, err = issueGrantToken(tx, Token{Kind: "refresh", ClientID: clientID, UserID: uid, Scope: g.Scope,
			AuthTime: g.AuthTime, IssuedAt: g.IssuedAt.Unix(), ExpiresAt: g.IssuedAt.Add(refreshTokenTTL).Unix()})
	}
	if err != nil {
		return exchangedGrant{}, err
	}
	return g, nil
}

func issueGrantToken(tx *sql.Tx, t Token) (string, error) {
	raw := randomToken()
	var uid any
	if t.UserID != 0 {
		uid = t.UserID
	}
	_, err := tx.Exec(`INSERT INTO tokens (token_hash, kind, client_id, user_id, scope, audience, auth_time, issued_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, hashToken(raw), t.Kind, t.ClientID, uid, t.Scope, t.Audience, t.AuthTime, t.IssuedAt, t.ExpiresAt)
	return raw, err
}

func (s *Server) issueClientCredentials(w http.ResponseWriter, r *http.Request) {
	id, secret, basic, ok := clientCredentials(w, r)
	if !ok {
		return
	}
	tx, err := s.store.db.Begin()
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", "could not issue token")
		return
	}
	defer tx.Rollback()
	// Acquire the write lock before reading the client, so disabling it cannot
	// interleave between authentication and issuance, even across processes.
	if _, err = tx.Exec(`UPDATE clients SET id = id WHERE id = ?`, id); err != nil {
		log.Printf("authenticate client: %v", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "could not issue token")
		return
	}
	app, err := scanApp(tx.QueryRow(`SELECT `+appColumns+` FROM clients WHERE id = ?`, id))
	ok = err == nil && !app.Disabled
	if err == nil && app.Disabled && app.Confidential() &&
		subtle.ConstantTimeCompare([]byte(hashToken(secret)), []byte(app.SecretHash)) == 1 {
		if auditErr := recordAuditWithDetail(tx, nil, "app_access_denied", "client", app.ID, "application is disabled"); auditErr != nil {
			log.Printf("audit disabled client-credentials refusal: %v", auditErr)
		} else if auditErr = tx.Commit(); auditErr != nil {
			log.Printf("commit disabled client-credentials refusal audit: %v", auditErr)
		}
	}
	if ok && app.Confidential() {
		ok = subtle.ConstantTimeCompare([]byte(hashToken(secret)), []byte(app.SecretHash)) == 1
	} else if ok && secret != "" {
		ok = false
	}
	if !ok {
		if basic {
			w.Header().Set("WWW-Authenticate", `Basic realm="keystone"`)
		}
		oauthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	if !app.Confidential() {
		oauthError(w, http.StatusBadRequest, "unauthorized_client", "public clients cannot use client_credentials")
		return
	}
	allowed, err := clientAPIScopes(tx, id)
	if err != nil {
		log.Printf("load client API scopes: %v", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "could not issue token")
		return
	}
	scope, audience, err := requestedAPIScopes(r.PostForm.Get("scope"), allowed)
	if err != nil {
		_, msg := userMessage(err)
		oauthError(w, http.StatusBadRequest, "invalid_scope", msg)
		return
	}
	now := time.Now()
	access, err := issueGrantToken(tx, Token{Kind: "access", ClientID: id, Scope: scope, Audience: audience,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(accessTokenTTL).Unix()})
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		log.Printf("issue token: %v", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "could not issue token")
		return
	}
	resp := map[string]any{
		"access_token": access, "token_type": "Bearer", "expires_in": int(accessTokenTTL.Seconds()),
	}
	if scope != "" {
		resp["scope"] = scope
	}
	writeJSON(w, http.StatusOK, resp)
}
