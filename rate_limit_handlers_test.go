package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func rateLimitPost(t *testing.T, srv *Server, path, addr, email, password string, htmx bool, forwarded string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"email": {email}, "password": {password}}
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.RemoteAddr = addr
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if htmx {
		r.Header.Set("HX-Request", "true")
	}
	if forwarded != "" {
		r.Header.Set("X-Forwarded-For", forwarded)
		r.Header.Set("X-Real-IP", forwarded)
	}
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	return w
}

func assertRateLimited(t *testing.T, w *httptest.ResponseRecorder, path string, htmx bool) {
	t.Helper()
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("%s: status = %d, want 429; body %q", path, w.Code, w.Body.String())
	}
	seconds, err := strconv.Atoi(w.Header().Get("Retry-After"))
	if err != nil || seconds <= 0 {
		t.Errorf("Retry-After = %q, want positive seconds", w.Header().Get("Retry-After"))
	}
	if w.Body.Len() == 0 {
		t.Error("empty rate-limit error")
	}
	if htmx {
		if got := w.Header().Get("HX-Retarget"); got != "#form-error" {
			t.Errorf("HTMX error target = %q, want #form-error", got)
		}
	} else if !strings.Contains(w.Body.String(), `id="form-error"`) || !strings.Contains(w.Body.String(), `action="`+path+`"`) {
		t.Errorf("normal response must include error region and form: %q", w.Body.String())
	}
}

func TestRateLimitHandlersAccount(t *testing.T) {
	for _, action := range []struct {
		path  string
		limit int
	}{
		{"/login", 5},
		{"/forgot-password", 3},
	} {
		for _, htmx := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/htmx=%v", action.path, htmx), func(t *testing.T) {
				srv, store, _ := newTestServer(t)
				mustUser(t, store, "limited@example.com", false)
				for i := 0; i < action.limit; i++ {
					w := rateLimitPost(t, srv, action.path, fmt.Sprintf("192.0.2.%d:1000", i+1), "limited@example.com", "wrong", htmx, "")
					want := http.StatusUnauthorized
					if action.path == "/forgot-password" {
						want = http.StatusOK
					}
					if w.Code != want {
						t.Fatalf("attempt %d: status = %d, want %d; %s", i+1, w.Code, want, w.Body)
					}
				}
				w := rateLimitPost(t, srv, action.path, "198.51.100.1:1000", " LIMITED@EXAMPLE.COM ", "password123", htmx, "")
				assertRateLimited(t, w, action.path, htmx)
				for _, c := range w.Result().Cookies() {
					if c.Name == sessionCookie && c.Value != "" {
						t.Fatal("rate-limited login issued a session")
					}
				}
				if action.path == "/forgot-password" {
					var count int
					if err := store.db.QueryRow("SELECT COUNT(*) FROM email_outbox WHERE template = 'reset'").Scan(&count); err != nil {
						t.Fatal(err)
					}
					if count != action.limit {
						t.Errorf("queued %d reset messages, want %d", count, action.limit)
					}
				}
			})
		}
	}
}

func TestRateLimitHandlersIP(t *testing.T) {
	for _, action := range []struct {
		path  string
		limit int
	}{
		{"/login", 20},
		{"/forgot-password", 10},
	} {
		for _, htmx := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/htmx=%v", action.path, htmx), func(t *testing.T) {
				srv, _, _ := newTestServer(t)
				for i := 0; i < action.limit; i++ {
					w := rateLimitPost(t, srv, action.path, fmt.Sprintf("192.0.2.1:%d", 1000+i), fmt.Sprintf("unknown%d@example.com", i), "wrong", htmx, fmt.Sprintf("198.51.100.%d", i+1))
					want := http.StatusUnauthorized
					if action.path == "/forgot-password" {
						want = http.StatusOK
					}
					if w.Code != want {
						t.Fatalf("attempt %d: status = %d, want %d; %s", i+1, w.Code, want, w.Body)
					}
				}
				w := rateLimitPost(t, srv, action.path, "[::ffff:192.0.2.1]:9999", "new@example.com", "wrong", htmx, "203.0.113.1")
				assertRateLimited(t, w, action.path, htmx)
				w = rateLimitPost(t, srv, action.path, "192.0.2.2:1", "different@example.com", "wrong", htmx, "192.0.2.1")
				if w.Code == http.StatusTooManyRequests {
					t.Fatal("different remote IP was limited by a spoofed proxy header")
				}
			})
		}
	}
}

func TestRateLimitHandlersInvalidInput(t *testing.T) {
	for _, path := range []string{"/login", "/forgot-password"} {
		for _, htmx := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/htmx=%v", path, htmx), func(t *testing.T) {
				srv, _, _ := newTestServer(t)
				for _, email := range []string{"", "not-an-email", strings.Repeat("x", 321)} {
					w := rateLimitPost(t, srv, path, "192.0.2.1:1000", email, "wrong", htmx, "")
					if w.Code == http.StatusTooManyRequests || w.Code >= 500 {
						t.Errorf("email length %d: unexpected status %d; %s", len(email), w.Code, w.Body)
					}
				}

				w := rateLimitPost(t, srv, path, "bad-address", "user@example.com", "wrong", htmx, "")
				if w.Code < 400 || w.Code >= 500 {
					t.Errorf("invalid RemoteAddr: status = %d, want a 4xx denial", w.Code)
				}
			})
		}
	}
}

func TestRateLimitHandlersInvalidAttemptsConsumeIPBudget(t *testing.T) {
	for _, action := range []struct {
		path  string
		limit int
	}{
		{"/login", 20},
		{"/forgot-password", 10},
	} {
		t.Run(action.path, func(t *testing.T) {
			srv, _, _ := newTestServer(t)
			for i := 0; i < action.limit; i++ {
				email := strings.Repeat("x", 321) + strconv.Itoa(i)
				w := rateLimitPost(t, srv, action.path, "192.0.2.1:123", email, "wrong", false, "")
				if w.Code == http.StatusTooManyRequests || w.Code >= 500 {
					t.Fatalf("invalid attempt %d: status %d", i+1, w.Code)
				}
			}
			w := rateLimitPost(t, srv, action.path, "192.0.2.1:456", "valid@example.com", "wrong", false, "")
			assertRateLimited(t, w, action.path, false)
		})
	}
}

func TestRateLimitHandlersActionsAreIndependent(t *testing.T) {
	srv, store, _ := newTestServer(t)
	mustUser(t, store, "independent@example.com", false)
	for i := 0; i < 5; i++ {
		w := rateLimitPost(t, srv, "/login", "192.0.2.1:1", "independent@example.com", "wrong", false, "")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("login attempt %d: status %d", i+1, w.Code)
		}
	}
	w := rateLimitPost(t, srv, "/login", "192.0.2.1:1", "independent@example.com", "password123", false, "")
	assertRateLimited(t, w, "/login", false)
	w = rateLimitPost(t, srv, "/forgot-password", "192.0.2.1:1", "independent@example.com", "", false, "")
	if w.Code != http.StatusOK {
		t.Fatalf("forgot-password after login limit: status %d", w.Code)
	}
}
