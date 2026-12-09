package main

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0) at
// /end-session. An app sends the browser here to end the Keystone session,
// optionally returning to one of its registered post-sign-out URIs.
//
// A valid id_token_hint for the signed-in person ends the session at once.
// Otherwise Keystone asks first, so another site cannot sign people out by
// linking here. A post_logout_redirect_uri is only followed when it is
// registered exactly for the app named by client_id or the hint's audience.

type endSessionRequest struct {
	ClientID, RedirectURI, State, Hint string
}

type idTokenHint struct {
	Sub string
	Aud string
}

// verifyIDTokenHint checks that raw is an ID token Keystone signed (expiry is
// ignored: a hint only identifies the session) and returns its subject and
// audience.
func (s *Server) verifyIDTokenHint(raw string) (idTokenHint, error) {
	bad := errors.New("invalid id_token_hint")
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || len(raw) > 8192 {
		return idTokenHint{}, bad
	}
	enc := base64.RawURLEncoding
	headerJSON, err1 := enc.DecodeString(parts[0])
	payloadJSON, err2 := enc.DecodeString(parts[1])
	sig, err3 := enc.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return idTokenHint{}, bad
	}
	var header struct{ Alg, Kid string }
	if json.Unmarshal(headerJSON, &header) != nil || header.Alg != "RS256" || header.Kid != s.kid {
		return idTokenHint{}, bad
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(&s.key.PublicKey, crypto.SHA256, digest[:], sig) != nil {
		return idTokenHint{}, bad
	}
	var claims struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud any    `json:"aud"`
	}
	if json.Unmarshal(payloadJSON, &claims) != nil || claims.Iss != s.issuer || claims.Sub == "" {
		return idTokenHint{}, bad
	}
	aud, ok := claims.Aud.(string)
	if !ok || aud == "" {
		return idTokenHint{}, bad
	}
	return idTokenHint{Sub: claims.Sub, Aud: aud}, nil
}

func (s *Server) endSessionPage(w http.ResponseWriter, status int, u *User, csrf, message string, req endSessionRequest, confirm bool) {
	data := map[string]any{"Request": req, "Confirm": confirm}
	s.render(w, status, "end_session.html", pageData{Title: "Sign out", User: u, CSRF: csrf, Error: message, Data: data})
}

func (s *Server) handleEndSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if err := r.ParseForm(); err != nil {
		s.endSessionPage(w, http.StatusBadRequest, nil, "", "Invalid sign-out request.", endSessionRequest{}, false)
		return
	}
	req := endSessionRequest{
		ClientID: r.Form.Get("client_id"), RedirectURI: r.Form.Get("post_logout_redirect_uri"),
		State: r.Form.Get("state"), Hint: r.Form.Get("id_token_hint"),
	}
	fail := func(msg string) {
		s.endSessionPage(w, http.StatusBadRequest, nil, "", msg, endSessionRequest{}, false)
	}

	var hint *idTokenHint
	if req.Hint != "" {
		h, err := s.verifyIDTokenHint(req.Hint)
		if err != nil {
			fail("The sign-out request carried an invalid ID token.")
			return
		}
		if req.ClientID != "" && req.ClientID != h.Aud {
			fail("The sign-out request names a different app than its ID token.")
			return
		}
		req.ClientID = h.Aud
		hint = &h
	}
	var app *App
	if req.ClientID != "" {
		a, err := s.store.appByID(req.ClientID)
		if err != nil {
			fail("The sign-out request names an unknown app.")
			return
		}
		app = &a
	}
	if req.RedirectURI != "" && (app == nil || !app.HasPostLogoutURI(req.RedirectURI)) {
		fail("The sign-out request asked to return to an address that app has not registered.")
		return
	}

	u, sess, signedIn := s.currentSession(r)
	if signedIn {
		confirmed := false
		switch {
		case hint != nil && hint.Sub == strconv.FormatInt(u.ID, 10):
			confirmed = true // the app proved which session it is ending
		case r.Method == http.MethodPost:
			if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(sess.CSRF)) != 1 {
				s.renderError(w, r, http.StatusForbidden, "Invalid or missing CSRF token. Reload the page and try again.")
				return
			}
			confirmed = true
		}
		if !confirmed {
			s.endSessionPage(w, http.StatusOK, &u, sess.CSRF, "", req, true)
			return
		}
		if c, err := r.Cookie(sessionCookie); err == nil {
			s.store.DeleteSession(c.Value)
		}
		s.setSessionCookie(w, "", -1)
	}

	if req.RedirectURI != "" {
		target, err := url.Parse(req.RedirectURI)
		if err != nil {
			fail("Invalid sign-out address.")
			return
		}
		if req.State != "" {
			q := target.Query()
			q.Set("state", req.State)
			target.RawQuery = q.Encode()
		}
		http.Redirect(w, r, target.String(), http.StatusSeeOther)
		return
	}
	s.endSessionPage(w, http.StatusOK, nil, "", "", endSessionRequest{}, false)
}
