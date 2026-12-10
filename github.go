package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type githubConfig struct {
	clientID, clientSecret, authorizeURL, tokenURL, userURL string
	client                                                  *http.Client
}

func githubConfigFromEnv() githubConfig {
	return githubConfig{
		clientID: os.Getenv("KEYSTONE_GITHUB_CLIENT_ID"), clientSecret: os.Getenv("KEYSTONE_GITHUB_CLIENT_SECRET"),
		authorizeURL: "https://github.com/login/oauth/authorize", tokenURL: "https://github.com/login/oauth/access_token",
		userURL: "https://api.github.com/user",
		client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
}

func (s *Server) profilePage(w http.ResponseWriter, status int, u User, sess Session, next, message string) {
	p := newPage("Complete your profile", u, sess, map[string]any{
		"Next": safeNext(next), "Configured": s.github.clientID != "" && s.github.clientSecret != "",
	})
	p.Error = message
	s.render(w, status, "profile.html", p)
}

func (s *Server) handleProfile(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	s.profilePage(w, http.StatusOK, u, sess, r.URL.Query().Get("next"), "")
}

func (s *Server) handleUpdateProfile(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	next := safeNext(r.PostFormValue("next"))
	err := s.store.updateProfileName(u.ID, r.PostFormValue("name"))
	if err != nil {
		status, msg := userMessage(err)
		if isHTMX(r) {
			s.htmxError(w, status, msg)
		} else {
			s.profilePage(w, status, u, sess, next, msg)
		}
		return
	}
	if !s.store.testGitHub.connected(u.GitHub, u.GitHubID) {
		next = "/profile?next=" + url.QueryEscape(next)
	}
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", next)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Store) updateProfileName(userID int64, raw string) error {
	name, err := validName(raw)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE users SET name = ? WHERE id = ? AND status = 'active'`, name, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	if err := recordAudit(tx, &userID, "profile_updated", "user", strconv.FormatInt(userID, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) handleGitHubConnect(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	if s.github.clientID == "" || s.github.clientSecret == "" {
		s.renderError(w, r, http.StatusServiceUnavailable, "GitHub connection is not configured.")
		return
	}
	if _, ok := r.PostForm["name"]; ok {
		if err := s.store.updateProfileName(u.ID, r.PostFormValue("name")); err != nil {
			status, msg := userMessage(err)
			if isHTMX(r) {
				s.htmxError(w, status, msg)
			} else {
				s.profilePage(w, status, u, sess, r.PostFormValue("next"), msg)
			}
			return
		}
	}
	state := randomToken()
	next := safeNext(r.PostFormValue("next"))
	tx, err := s.store.db.Begin()
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not start GitHub connection.")
		return
	}
	defer tx.Rollback()
	_, err = tx.Exec(`DELETE FROM github_oauth_states WHERE expires_at <= ? OR session_hash = ?`,
		s.store.now().Unix(), hashToken(sess.token))
	var inserted int64
	if err == nil {
		var result interface{ RowsAffected() (int64, error) }
		result, err = tx.Exec(`INSERT INTO github_oauth_states (state_hash, session_hash, next, epoch, expires_at)
		SELECT ?, ?, ?, github_epoch, ? FROM users WHERE id = ? AND status = 'active'`,
			hashToken(state), hashToken(sess.token), next, s.store.now().Add(10*time.Minute).Unix(), u.ID)
		if err == nil {
			inserted, err = result.RowsAffected()
		}
	}
	if err == nil && inserted != 1 {
		err = ErrNotFound
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		log.Printf("start GitHub connection: %v", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not start GitHub connection.")
		return
	}
	target, err := url.Parse(s.github.authorizeURL)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not start GitHub connection.")
		return
	}
	q := target.Query()
	q.Set("client_id", s.github.clientID)
	q.Set("redirect_uri", s.issuer+"/github/callback")
	q.Set("state", state)
	target.RawQuery = q.Encode()
	w.Header().Set("Cache-Control", "no-store")
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", target.String())
		return
	}
	http.Redirect(w, r, target.String(), http.StatusSeeOther)
}

func (s *Server) handleGitHubCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// Sign-in and invite attempts have their own states; anything else is a
	// signed-in person connecting GitHub to their profile.
	if state := r.URL.Query().Get("state"); state != "" && len(state) <= 256 {
		st, found, ok, err := s.takeGitHubLoginState(r, state)
		if err != nil {
			log.Printf("GitHub sign-in state: %v", err)
			s.renderError(w, r, http.StatusInternalServerError, "Could not finish GitHub sign-in.")
			return
		}
		if found {
			if !ok {
				s.renderError(w, r, http.StatusBadRequest, "Invalid or expired GitHub sign-in. Please start again.")
				return
			}
			s.finishGitHubSignIn(w, r, st)
			return
		}
	}
	u, sess, ok := s.currentSession(r)
	if !ok || u.ForcePasswordChange {
		s.renderError(w, r, http.StatusUnauthorized, "Your session has expired. Start the GitHub connection again.")
		return
	}
	state := r.URL.Query().Get("state")
	if state == "" || len(state) > 256 {
		s.renderError(w, r, http.StatusBadRequest, "Invalid GitHub connection state.")
		return
	}
	var next string
	var epoch int64
	err := s.store.db.QueryRow(`DELETE FROM github_oauth_states
		WHERE state_hash = ? AND session_hash = ? AND expires_at > ? RETURNING next, epoch`,
		hashToken(state), hashToken(sess.token), s.store.now().Unix()).Scan(&next, &epoch)
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid or expired GitHub connection state.")
		return
	}
	code := r.URL.Query().Get("code")
	if r.URL.Query().Get("error") != "" || code == "" || len(code) > 2048 {
		s.profilePage(w, http.StatusUnprocessableEntity, u, sess, next, "GitHub connection was not completed.")
		return
	}
	login, id, err := s.githubIdentity(r.Context(), code)
	if err != nil {
		log.Printf("GitHub connection failed: %v", err)
		s.profilePage(w, http.StatusBadGateway, u, sess, next, "Could not verify your GitHub account. Please try again.")
		return
	}
	err = s.store.connectGitHub(u.ID, sess.token, epoch, login, id)
	if err != nil {
		if errors.Is(err, ErrConflict) {
			s.profilePage(w, http.StatusUnprocessableEntity, u, sess, next, "This GitHub account is already connected to another person.")
		} else if errors.Is(err, ErrTestGitHubLogin) {
			s.profilePage(w, http.StatusUnprocessableEntity, u, sess, next, testGitHubLoginMessage)
		} else {
			log.Printf("save GitHub connection: %v", err)
			s.profilePage(w, http.StatusUnprocessableEntity, u, sess, next, "Could not save your GitHub connection. Please try again.")
		}
		return
	}
	http.Redirect(w, r, safeNext(next), http.StatusSeeOther)
}

func (s *Server) githubIdentity(ctx context.Context, code string) (string, int64, error) {
	values := url.Values{"client_id": {s.github.clientID}, "client_secret": {s.github.clientSecret},
		"code": {code}, "redirect_uri": {s.issuer + "/github/callback"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.github.tokenURL, strings.NewReader(values.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := s.githubJSON(req, &token); err != nil || token.AccessToken == "" {
		return "", 0, errors.New("token exchange failed")
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, s.github.userURL, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Keystone")
	var profile struct {
		Login string `json:"login"`
		ID    int64  `json:"id"`
	}
	if err := s.githubJSON(req, &profile); err != nil || !validGitHubLogin(profile.Login) || profile.ID <= 0 {
		return "", 0, errors.New("invalid GitHub profile")
	}
	return profile.Login, profile.ID, nil
}

func (s *Server) githubJSON(req *http.Request, dst any) error {
	resp, err := s.github.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub returned status %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(dst)
}

func validGitHubLogin(login string) bool {
	if len(login) == 0 || len(login) > 39 || login[0] == '-' || login[len(login)-1] == '-' {
		return false
	}
	for _, c := range login {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func (s *Store) connectGitHub(userID int64, session string, epoch int64, login string, id int64) error {
	if _, reserved := s.testGitHub.number(login); reserved {
		return ErrTestGitHubLogin
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE users SET github = ?, github_id = ?, github_epoch = github_epoch + 1
		WHERE id = ? AND status = 'active' AND github_epoch = ?
		AND EXISTS (SELECT 1 FROM sessions WHERE token_hash = ? AND user_id = ? AND expires_at > ?)`,
		login, id, userID, epoch, hashToken(session), userID, s.now().Unix())
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	for _, table := range []string{"tokens", "auth_codes"} {
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE user_id = ?`, userID); err != nil {
			return err
		}
	}
	if err := recordAudit(tx, &userID, "github_connected", "user", strconv.FormatInt(userID, 10)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) handleGitHubDisconnect(w http.ResponseWriter, r *http.Request, u User, sess Session) {
	id, ok := pathID(r, "id")
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Not found.")
		return
	}
	tx, err := s.store.db.Begin()
	if err == nil {
		defer tx.Rollback()
		var res interface{ RowsAffected() (int64, error) }
		action := "github_disconnected"
		var testIdentity bool
		if tx.QueryRow(`SELECT COALESCE(github_id, 0) < 0 FROM users WHERE id = ?`, id).Scan(&testIdentity) == nil && testIdentity {
			action = "github_test_identity_removed"
		}
		res, err = tx.Exec(`UPDATE users SET github = '', github_id = NULL, github_epoch = github_epoch + 1 WHERE id = ?`, id)
		if err == nil {
			if n, _ := res.RowsAffected(); n == 0 {
				err = ErrNotFound
			}
		}
		if err == nil {
			_, err = tx.Exec(`DELETE FROM github_oauth_states WHERE session_hash IN (SELECT token_hash FROM sessions WHERE user_id = ?)`, id)
		}
		for _, table := range []string{"tokens", "auth_codes"} {
			if err == nil {
				_, err = tx.Exec(`DELETE FROM `+table+` WHERE user_id = ?`, id)
			}
		}
		if err == nil {
			err = recordAudit(tx, &u.ID, action, "user", strconv.FormatInt(id, 10))
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		status, msg := userMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	target := "/admin/users/" + strconv.FormatInt(id, 10)
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", target)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}
