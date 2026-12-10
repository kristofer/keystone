package main

import (
	"crypto/subtle"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// "Sign in with GitHub" and "accept an invite with GitHub". Both start with a
// POST that binds a state to this browser through githubLoginCookie, go to
// GitHub, and return to the shared /github/callback. Accounts are matched by
// GitHub's numeric user id only; these flows never create an account.

const (
	githubLoginCookie = "keystone_github"
	githubLoginTTL    = 10 * time.Minute
)

func (s *Server) githubConfigured() bool {
	return s.github.clientID != "" && s.github.clientSecret != ""
}

// loginData is the data for the sign-in page.
func (s *Server) loginData(next, email string) map[string]string {
	d := map[string]string{"Next": next, "Email": email}
	if s.githubConfigured() {
		d["GitHub"] = "on"
	}
	return d
}

func (s *Server) renderLogin(w http.ResponseWriter, status int, next, email, message string) {
	s.render(w, status, "login.html", pageData{Title: "Sign in", Error: message, Data: s.loginData(next, email)})
}

func (s *Server) renderInvitePage(w http.ResponseWriter, status int, message string) {
	s.render(w, status, "set_password.html", pageData{Title: "Set password", Error: message, Data: map[string]string{}})
}

// startGitHubSignIn records a pending attempt and redirects the browser to GitHub.
func (s *Server) startGitHubSignIn(w http.ResponseWriter, r *http.Request, purpose, inviteHash, next string) {
	browser := ""
	if c, err := r.Cookie(githubLoginCookie); err == nil && len(c.Value) >= 32 && len(c.Value) <= 128 {
		browser = c.Value // reuse, so attempts in two tabs don't cancel each other
	} else {
		browser = randomToken()
	}
	state := randomToken()
	now := s.store.now()
	if _, err := s.store.db.Exec(`DELETE FROM github_login_states WHERE expires_at <= ?`, now.Unix()); err != nil {
		log.Printf("purge GitHub sign-in states: %v", err)
	}
	if _, err := s.store.db.Exec(`INSERT INTO github_login_states (state_hash, browser_hash, purpose, invite_hash, next, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)`, hashToken(state), hashToken(browser), purpose, inviteHash, safeNext(next),
		now.Add(githubLoginTTL).Unix()); err != nil {
		log.Printf("start GitHub sign-in: %v", err)
		s.renderError(w, r, http.StatusInternalServerError, "Could not start GitHub sign-in.")
		return
	}
	target, err := url.Parse(s.github.authorizeURL)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not start GitHub sign-in.")
		return
	}
	q := target.Query()
	q.Set("client_id", s.github.clientID)
	q.Set("redirect_uri", s.issuer+"/github/callback")
	q.Set("state", state)
	target.RawQuery = q.Encode()
	http.SetCookie(w, &http.Cookie{
		Name: githubLoginCookie, Value: browser, Path: "/", MaxAge: int(githubLoginTTL.Seconds()),
		HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Cache-Control", "no-store")
	if isHTMX(r) {
		w.Header().Set("HX-Redirect", target.String())
		return
	}
	http.Redirect(w, r, target.String(), http.StatusSeeOther)
}

// handleGitHubLoginStart starts "Sign in with GitHub" (POST /login/github).
func (s *Server) handleGitHubLoginStart(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.PostFormValue("next"))
	if !s.githubConfigured() {
		s.renderError(w, r, http.StatusServiceUnavailable, "GitHub sign-in is not configured.")
		return
	}
	// No password is checked here; GitHub authenticates. Limit starts per IP
	// only, so pending states cannot be flooded from one address.
	if !s.allowBrowserAttempt(w, r, GitHubStartRateLimit, "github", "login.html", "Sign in", s.loginData(next, "")) {
		return
	}
	s.startGitHubSignIn(w, r, "login", "", next)
}

// handleInviteGitHubStart starts accepting an invite with GitHub instead of a
// password (POST /set-password/github).
func (s *Server) handleInviteGitHubStart(w http.ResponseWriter, r *http.Request) {
	if !s.githubConfigured() {
		s.renderError(w, r, http.StatusServiceUnavailable, "GitHub sign-in is not configured.")
		return
	}
	token := r.PostFormValue("token")
	if _, err := s.store.peekEmailToken(token, "invite"); err != nil {
		s.renderInvitePage(w, http.StatusGone, "This link is invalid, expired or already used.")
		return
	}
	s.startGitHubSignIn(w, r, "invite", hashToken(token), "/")
}

type githubLoginState struct {
	Purpose, InviteHash, Next string
}

// takeGitHubLoginState consumes a pending sign-in state. found reports whether
// the state belongs to these flows at all; ok whether it is live and was
// started by this browser.
func (s *Server) takeGitHubLoginState(r *http.Request, state string) (st githubLoginState, found, ok bool, err error) {
	var browserHash string
	var expires int64
	err = s.store.db.QueryRow(`DELETE FROM github_login_states WHERE state_hash = ?
		RETURNING browser_hash, purpose, invite_hash, next, expires_at`, hashToken(state)).
		Scan(&browserHash, &st.Purpose, &st.InviteHash, &st.Next, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return st, false, false, nil
	}
	if err != nil {
		return st, false, false, err
	}
	c, cookieErr := r.Cookie(githubLoginCookie)
	ok = cookieErr == nil && expires > s.store.now().Unix() &&
		subtle.ConstantTimeCompare([]byte(hashToken(c.Value)), []byte(browserHash)) == 1
	return st, true, ok, nil
}

// finishGitHubSignIn handles callbacks for the sign-in and invite flows.
func (s *Server) finishGitHubSignIn(w http.ResponseWriter, r *http.Request, st githubLoginState) {
	q := r.URL.Query()
	completed := q.Get("error") == "" && q.Get("code") != "" && len(q.Get("code")) <= 2048
	var login string
	var githubID int64
	var err error
	if completed {
		login, githubID, err = s.githubIdentity(r.Context(), q.Get("code"))
		if err != nil {
			log.Printf("GitHub sign-in failed: %v", err)
		}
	}
	if st.Purpose == "invite" {
		if !completed || err != nil {
			s.renderInvitePage(w, http.StatusUnprocessableEntity,
				"GitHub sign-in was not completed. Open the invitation link again to try again or set a password.")
			return
		}
		u, err := s.store.acceptInviteWithGitHub(st.InviteHash, login, githubID)
		switch {
		case errors.Is(err, ErrTestGitHubLogin):
			s.renderInvitePage(w, http.StatusUnprocessableEntity, testGitHubLoginMessage+" Open the invitation link again to try again or set a password.")
			return
		case errors.Is(err, ErrConflict):
			s.renderInvitePage(w, http.StatusUnprocessableEntity,
				"This GitHub account is already connected to another person. Open the invitation link again to use a different GitHub account or set a password.")
			return
		case errors.Is(err, ErrNotFound):
			s.renderInvitePage(w, http.StatusGone, "This link is invalid, expired or already used.")
			return
		case err != nil:
			log.Printf("accept invite with GitHub: %v", err)
			s.renderInvitePage(w, http.StatusInternalServerError, "Could not finish setting up your account. Please try again.")
			return
		}
		s.signInWithGitHub(w, r, u, githubID, "/")
		return
	}
	if !completed {
		s.renderLogin(w, http.StatusUnauthorized, st.Next, "", "GitHub sign-in was not completed.")
		return
	}
	if err != nil {
		s.renderLogin(w, http.StatusBadGateway, st.Next, "", "Could not verify your GitHub account. Please try again.")
		return
	}
	u, err := s.store.userByGitHubID(githubID)
	if err != nil || u.Status != "active" {
		if err != nil && !errors.Is(err, ErrNotFound) {
			log.Printf("GitHub sign-in lookup: %v", err)
		}
		s.renderLogin(w, http.StatusUnauthorized, st.Next, "",
			"No active Keystone account is connected to this GitHub account. Sign in with your email and password, then connect GitHub from your profile.")
		return
	}
	s.signInWithGitHub(w, r, u, githubID, st.Next)
}

func (s *Server) signInWithGitHub(w http.ResponseWriter, r *http.Request, u User, githubID int64, next string) {
	raw, err := s.store.createGitHubLoginSession(u.ID, githubID, sessionTTL)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			s.renderLogin(w, http.StatusUnauthorized, next, "", "No active Keystone account is connected to this GitHub account.")
			return
		}
		status, msg := userMessage(err)
		s.renderError(w, r, status, msg)
		return
	}
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.store.DeleteSession(c.Value)
	}
	s.setSessionCookie(w, raw, int(sessionTTL.Seconds()))
	http.SetCookie(w, &http.Cookie{Name: githubLoginCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode})
	if u.ForcePasswordChange {
		http.Redirect(w, r, "/account/password", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, safeNext(next), http.StatusSeeOther)
}

func (s *Store) userByGitHubID(id int64) (User, error) {
	return scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE github_id = ?`, id))
}

// createGitHubLoginSession starts a session for an active user whose
// connected GitHub account is still githubID.
func (s *Store) createGitHubLoginSession(userID, githubID int64, ttl time.Duration) (string, error) {
	raw := randomToken()
	now := s.now()
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE users SET last_login_at = ? WHERE id = ? AND status = 'active' AND github_id = ?`,
		now.Unix(), userID, githubID)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", ErrNotFound
	}
	if _, err := tx.Exec(`INSERT INTO sessions (token_hash, user_id, csrf, auth_time, expires_at) VALUES (?, ?, ?, ?, ?)`,
		hashToken(raw), userID, randomToken(), now.Unix(), now.Add(ttl).Unix()); err != nil {
		return "", err
	}
	return raw, tx.Commit()
}

// acceptInviteWithGitHub activates an invited account by connecting a GitHub
// account instead of setting a password. The invite link proves the email
// address. A GitHub account already connected to someone else is a conflict,
// and the invite stays usable.
func (s *Store) acceptInviteWithGitHub(inviteHash, login string, githubID int64) (User, error) {
	if _, reserved := s.testGitHub.number(login); reserved {
		return User{}, ErrTestGitHubLogin
	}
	tx, err := s.db.Begin()
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	var userID int64
	err = tx.QueryRow(`SELECT t.user_id FROM email_tokens t JOIN users u ON u.id = t.user_id
		WHERE t.token_hash = ? AND t.purpose = 'invite' AND t.used_at IS NULL AND t.expires_at > ? AND u.status = 'invited'`,
		inviteHash, s.now().Unix()).Scan(&userID)
	if err != nil {
		return User{}, notFound(err)
	}
	res, err := tx.Exec(`UPDATE users SET github = ?, github_id = ?, github_epoch = github_epoch + 1, status = 'active',
		email_verified_at = COALESCE(email_verified_at, ?), force_password_change = 0
		WHERE id = ? AND status = 'invited'`, login, githubID, s.now().Unix(), userID)
	if isUnique(err) {
		return User{}, ErrConflict
	}
	if err != nil {
		return User{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return User{}, ErrNotFound
	}
	if _, err := tx.Exec(`UPDATE email_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL`, s.now().Unix(), userID); err != nil {
		return User{}, err
	}
	if err := recordAudit(tx, &userID, "github_connected", "user", strconv.FormatInt(userID, 10)); err != nil {
		return User{}, err
	}
	u, err := scanUser(tx.QueryRow(`SELECT `+userCols+` FROM users WHERE id = ?`, userID))
	if err != nil {
		return User{}, err
	}
	return u, tx.Commit()
}
