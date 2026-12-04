package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBillboardLoginAndUserValidity(t *testing.T) {
	var active atomic.Bool
	active.Store(true)
	var challenge string
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/authorize":
			q := r.URL.Query()
			if q.Get("client_id") != "billboard" || q.Get("scope") != "openid" ||
				q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" {
				t.Errorf("unexpected authorization request: %v", q)
			}
			challenge = q.Get("code_challenge")
			http.Redirect(w, r, q.Get("redirect_uri")+"?code=valid&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
		case "/token":
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			hash := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if r.Form.Get("code") != "valid" || r.Form.Get("client_id") != "billboard" ||
				base64.RawURLEncoding.EncodeToString(hash[:]) != challenge {
				http.Error(w, "bad grant", http.StatusBadRequest)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": "private-token", "token_type": "Bearer", "expires_in": 3600})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer "+"private-token" || !active.Load() {
				http.Error(w, "invalid token", http.StatusUnauthorized)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"sub": "1"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()

	app, err := newBillboard(provider.URL, "http://localhost:8081", "billboard")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(app)
	defer server.Close()
	app.redirectURI = server.URL + "/callback"
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}

	resp, err := client.Get(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "CodeHavn's Coming Attractions") {
		t.Fatalf("authenticated page: %d %q", resp.StatusCode, body)
	}
	for _, c := range jar.Cookies(resp.Request.URL) {
		if c.Value == "private-token" {
			t.Fatal("access token exposed in browser cookie")
		}
	}
	active.Store(false)
	noRedirect := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err = noRedirect.Get(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || strings.Contains(resp.Header.Get("Location"), "private-token") {
		t.Fatalf("invalid user should not see the page: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestBillboardRejectsInvalidCallback(t *testing.T) {
	app, err := newBillboard("http://localhost:8080", "http://localhost:8081", "billboard")
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/callback", "/callback?code=x&state=wrong", "/callback?error=access_denied"} {
		w := httptest.NewRecorder()
		app.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "Coming Attractions") {
			t.Errorf("%s: status %d, body %s", target, w.Code, w.Body)
		}
	}
}

func TestBillboardRejectsUnsafeConfiguration(t *testing.T) {
	for _, tc := range []struct{ issuer, base, client string }{
		{"http://example.com", "http://localhost:8081", "client"},
		{"http://localhost:8080", "http://example.com", "client"},
		{"http://localhost:8080", "http://localhost:8081", ""},
		{"https://user@example.com", "https://billboard.example.com", "client"},
		{"https://example.com?x=1", "https://billboard.example.com", "client"},
	} {
		if _, err := newBillboard(tc.issuer, tc.base, tc.client); err == nil {
			t.Errorf("accepted unsafe config: %+v", tc)
		}
	}
}

func TestConcurrentLoginTransactions(t *testing.T) {
	app, err := newBillboard("http://localhost:8080", "http://localhost:8081", "billboard")
	if err != nil {
		t.Fatal(err)
	}
	var callbacks []string
	var cookies []*http.Cookie
	for range 2 {
		w := httptest.NewRecorder()
		app.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
		location, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		callbacks = append(callbacks, "/callback?error=denied&state="+url.QueryEscape(location.Query().Get("state")))
		cookies = append(cookies, w.Result().Cookies()...)
	}
	if len(cookies) != 2 || cookies[0].Name == cookies[1].Name {
		t.Fatalf("concurrent logins must use separate cookies: %v", cookies)
	}
	for _, target := range callbacks {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest || len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].MaxAge != -1 {
			t.Fatalf("callback did not consume its transaction: %d %v", w.Code, w.Result().Cookies())
		}
	}
}

func TestLoginTransactionsAreBounded(t *testing.T) {
	app, err := newBillboard("http://localhost:8080", "http://localhost:8081", "billboard")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4096 {
		app.transactions[time.Unix(int64(i), 0).String()] = transaction{expires: time.Now().Add(time.Minute)}
	}
	w := httptest.NewRecorder()
	app.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusServiceUnavailable || len(app.transactions) != 4096 {
		t.Fatalf("login limit: status %d, transactions %d", w.Code, len(app.transactions))
	}
}
