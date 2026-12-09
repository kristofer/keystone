// Command billboard is a small example Keystone client.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const page = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>CodeHavn's Coming Attractions</title></head>
<body>
<main>
<h1>CodeHavn's Coming Attractions</h1>
<ul>
<li>Volunteer Voyage: match volunteers with wonderfully improbable missions.</li>
<li>Donation Disco: give every fundraising campaign its own imaginary dance floor.</li>
<li>Cohort Compass: help learners navigate their next community coding adventure.</li>
<li>Impact Observatory: turn community milestones into constellations.</li>
</ul>
</main>
</body>
</html>`

type transaction struct {
	verifier string
	secret   string
	expires  time.Time
}

type session struct {
	token   string
	expires time.Time
}

type billboard struct {
	issuer, redirectURI, clientID string
	secure                        bool
	client                        *http.Client
	mu                            sync.Mutex
	lastCleanup                   time.Time
	transactions                  map[string]transaction
	sessions                      map[string]session
}

func checkedURL(raw string, originOnly bool) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.Scheme != "https" && u.Scheme != "http") || (originOnly && u.Path != "" && u.Path != "/") {
		return "", errors.New("URL must be an absolute http(s) URL without credentials, query or fragment")
	}
	if u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New("HTTP is only permitted on loopback")
		}
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func newBillboard(issuer, baseURL, clientID string) (*billboard, error) {
	issuer, err := checkedURL(issuer, false)
	if err != nil {
		return nil, fmt.Errorf("issuer: %w", err)
	}
	baseURL, err = checkedURL(baseURL, true)
	if err != nil {
		return nil, fmt.Errorf("billboard URL: %w", err)
	}
	if strings.TrimSpace(clientID) == "" {
		return nil, errors.New("client ID is required")
	}
	return &billboard{
		issuer: issuer, redirectURI: baseURL + "/callback", clientID: clientID,
		secure: strings.HasPrefix(baseURL, "https://"),
		client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		transactions: make(map[string]transaction), sessions: make(map[string]session),
	}, nil
}

func randomValue() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (b *billboard) cookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: b.secure, SameSite: http.SameSiteLaxMode})
}

func (b *billboard) cleanup() {
	now := time.Now()
	if now.Sub(b.lastCleanup) < time.Minute {
		return
	}
	b.lastCleanup = now
	for k, v := range b.transactions {
		if !v.expires.After(now) {
			delete(b.transactions, k)
		}
	}
	for k, v := range b.sessions {
		if !v.expires.After(now) {
			delete(b.sessions, k)
		}
	}
}

func (b *billboard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case "/":
		b.home(w, r)
	case "/callback":
		b.callback(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (b *billboard) home(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("billboard_session"); err == nil {
		b.mu.Lock()
		b.cleanup()
		s, ok := b.sessions[c.Value]
		b.mu.Unlock()
		if ok && s.expires.After(time.Now()) {
			req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, b.issuer+"/userinfo", nil)
			if err == nil {
				req.Header.Set("Authorization", "Bearer "+s.token)
				resp, err := b.client.Do(req)
				if err == nil {
					var user struct {
						Sub string `json:"sub"`
					}
					err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&user)
					resp.Body.Close()
					if resp.StatusCode == http.StatusOK && err == nil && user.Sub != "" {
						w.Header().Set("Content-Type", "text/html; charset=utf-8")
						io.WriteString(w, page)
						return
					}
					if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
						http.Error(w, "identity provider unavailable", http.StatusServiceUnavailable)
						return
					}
				} else {
					http.Error(w, "identity provider unavailable", http.StatusServiceUnavailable)
					return
				}
			}
			b.mu.Lock()
			delete(b.sessions, c.Value)
			b.mu.Unlock()
		}
		b.cookie(w, "billboard_session", "", -1)
	}
	b.startLogin(w, r)
}

func (b *billboard) startLogin(w http.ResponseWriter, r *http.Request) {
	state, err := randomValue()
	if err != nil {
		http.Error(w, "could not start login", http.StatusInternalServerError)
		return
	}
	verifier, err := randomValue()
	if err != nil {
		http.Error(w, "could not start login", http.StatusInternalServerError)
		return
	}
	secret, err := randomValue()
	if err != nil {
		http.Error(w, "could not start login", http.StatusInternalServerError)
		return
	}
	b.mu.Lock()
	b.cleanup()
	if len(b.transactions) >= 4096 {
		b.mu.Unlock()
		http.Error(w, "too many login attempts", http.StatusServiceUnavailable)
		return
	}
	b.transactions[state] = transaction{verifier: verifier, secret: secret, expires: time.Now().Add(5 * time.Minute)}
	b.mu.Unlock()
	b.cookie(w, "billboard_state_"+state, secret, 300)
	challenge := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id": {b.clientID}, "redirect_uri": {b.redirectURI}, "response_type": {"code"},
		"scope": {"openid"}, "state": {state}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])},
	}
	http.Redirect(w, r, b.issuer+"/authorize?"+q.Encode(), http.StatusSeeOther)
}

func (b *billboard) callback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	b.mu.Lock()
	b.cleanup()
	tx, ok := b.transactions[state]
	c, err := r.Cookie("billboard_state_" + state)
	valid := ok && tx.expires.After(time.Now()) && err == nil &&
		subtle.ConstantTimeCompare([]byte(c.Value), []byte(tx.secret)) == 1
	if valid {
		delete(b.transactions, state)
	}
	b.mu.Unlock()
	if !valid {
		http.Error(w, "invalid login response", http.StatusBadRequest)
		return
	}
	b.cookie(w, "billboard_state_"+state, "", -1)
	if r.URL.Query().Get("code") == "" || r.URL.Query().Get("error") != "" {
		http.Error(w, "invalid login response", http.StatusBadRequest)
		return
	}
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {b.clientID},
		"code": {r.URL.Query().Get("code")}, "redirect_uri": {b.redirectURI}, "code_verifier": {tx.verifier}}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, b.issuer+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		http.Error(w, "login failed", http.StatusBadGateway)
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := b.client.Do(req)
	if err != nil {
		http.Error(w, "login failed", http.StatusBadGateway)
		return
	}
	var result struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || err != nil || result.AccessToken == "" ||
		!strings.EqualFold(result.TokenType, "Bearer") || result.ExpiresIn <= 0 {
		http.Error(w, "login failed", http.StatusBadGateway)
		return
	}
	id, err := randomValue()
	if err != nil {
		http.Error(w, "login failed", http.StatusInternalServerError)
		return
	}
	if result.ExpiresIn > 3600 {
		result.ExpiresIn = 3600
	}
	b.mu.Lock()
	b.cleanup()
	if len(b.sessions) >= 4096 {
		b.mu.Unlock()
		http.Error(w, "too many sessions", http.StatusServiceUnavailable)
		return
	}
	b.sessions[id] = session{token: result.AccessToken, expires: time.Now().Add(time.Duration(result.ExpiresIn) * time.Second)}
	b.mu.Unlock()
	b.cookie(w, "billboard_session", id, result.ExpiresIn)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	addr := flag.String("addr", envOr("BILLBOARD_ADDR", ":8081"), "listen address")
	issuer := flag.String("issuer", envOr("KEYSTONE_ISSUER", "http://localhost:9210"), "Keystone issuer URL")
	baseURL := flag.String("url", envOr("BILLBOARD_URL", "http://localhost:8081"), "public Billboard origin")
	clientID := flag.String("client-id", os.Getenv("BILLBOARD_CLIENT_ID"), "registered public client ID")
	flag.Parse()
	app, err := newBillboard(*issuer, *baseURL, *clientID)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: *addr, Handler: app, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	log.Printf("billboard listening on %s", *addr)
	log.Fatal(srv.ListenAndServe())
}
