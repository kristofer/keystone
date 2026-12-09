package main

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRateLimiterDimensions(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := NewRateLimiter()
	l.now = func() time.Time { return now }

	for i := 0; i < 5; i++ {
		if ok, _ := l.Allow(LoginRateLimit, fmt.Sprintf("192.0.2.%d:123", i+1), "Alice@example.com"); !ok {
			t.Fatalf("account request %d denied", i)
		}
	}
	if ok, wait := l.Allow(LoginRateLimit, "192.0.2.99:456", " alice@EXAMPLE.com "); ok || wait != 15*time.Minute {
		t.Fatalf("canonical account limit: got %v, %v", ok, wait)
	}
	// A rejected account attempt must still consume the IP budget.
	for i := 0; i < 19; i++ {
		if ok, _ := l.Allow(LoginRateLimit, "192.0.2.99:789", fmt.Sprintf("other%d@example.com", i)); !ok {
			t.Fatalf("IP request %d denied", i)
		}
	}
	if ok, _ := l.Allow(LoginRateLimit, "192.0.2.99:1", "another@example.com"); ok {
		t.Fatal("account-rejected attempt did not count against IP")
	}
	// A rejected IP attempt must also consume the account budget.
	for i := 0; i < 4; i++ {
		if ok, _ := l.Allow(LoginRateLimit, fmt.Sprintf("198.51.100.%d:1", i+1), "another@example.com"); !ok {
			t.Fatalf("account request %d denied", i)
		}
	}
	if ok, _ := l.Allow(LoginRateLimit, "198.51.100.10:1", "another@example.com"); ok {
		t.Fatal("IP-rejected attempt did not count against account")
	}
	if ok, _ := l.Allow(ForgotPasswordRateLimit, "192.0.2.99:1", "alice@example.com"); !ok {
		t.Fatal("login counters affected forgot-password counters")
	}
	now = now.Add(15 * time.Minute)
	if ok, wait := l.Allow(LoginRateLimit, "192.0.2.99:1", "ALICE@example.com"); !ok || wait != 0 {
		t.Fatalf("expired counters: got %v, %v", ok, wait)
	}
}

func TestRateLimiterForgotPasswordAndCanonicalIP(t *testing.T) {
	l := NewRateLimiter()
	for i, addr := range []string{"[::ffff:192.0.2.1]:1", "192.0.2.1:2", "192.0.2.1"} {
		if ok, _ := l.Allow(ForgotPasswordRateLimit, addr, "user@example.com"); !ok {
			t.Fatalf("request %d denied", i)
		}
	}
	if ok, wait := l.Allow(ForgotPasswordRateLimit, "192.0.2.2:1", " USER@example.com "); ok || wait <= 0 {
		t.Fatalf("forgot-password account limit: got %v, %v", ok, wait)
	}
	for i := 0; i < 7; i++ {
		if ok, _ := l.Allow(ForgotPasswordRateLimit, "192.0.2.1:123", fmt.Sprintf("user%d@example.com", i)); !ok {
			t.Fatalf("IP request %d denied", i)
		}
	}
	if ok, _ := l.Allow(ForgotPasswordRateLimit, "[::ffff:192.0.2.1]:99", "other@example.com"); ok {
		t.Fatal("mapped IPv4 bypassed IP limit")
	}
}

func TestRateLimiterInvalidInput(t *testing.T) {
	l := NewRateLimiter()
	for _, tc := range []struct {
		kind    RateLimitKind
		addr    string
		account string
	}{
		{LoginRateLimit, "", "a@example.com"},
		{LoginRateLimit, "example.com:123", "a@example.com"},
		{LoginRateLimit, "192.0.2.1:notaport", "a@example.com"},
		{LoginRateLimit, "192.0.2.1:1", ""},
		{LoginRateLimit, "192.0.2.1:1", string(make([]byte, 321))},
		{RateLimitKind(99), "192.0.2.1:1", "a@example.com"},
	} {
		if ok, wait := l.Allow(tc.kind, tc.addr, tc.account); ok || wait != 0 {
			t.Errorf("Allow(%v, %q, %q) = %v, %v", tc.kind, tc.addr, tc.account, ok, wait)
		}
	}
	if len(l.ips) != 0 || len(l.accounts) != 0 {
		t.Fatal("invalid input created counters")
	}
}

func TestRateLimiterBoundedAndExpiry(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := NewRateLimiter()
	l.now = func() time.Time { return now }
	l.maxEntries = 2
	for i := 1; i <= 2; i++ {
		if ok, _ := l.Allow(LoginRateLimit, fmt.Sprintf("192.0.2.%d:1", i), fmt.Sprintf("%d@example.com", i)); !ok {
			t.Fatal("unexpected capacity denial")
		}
	}
	if ok, wait := l.Allow(LoginRateLimit, "192.0.2.3:1", "3@example.com"); ok || wait != 15*time.Minute {
		t.Fatalf("capacity should fail closed: %v, %v", ok, wait)
	}
	if len(l.ips) != 2 || len(l.accounts) != 2 {
		t.Fatalf("unbounded counters: %d IPs, %d accounts", len(l.ips), len(l.accounts))
	}
	now = now.Add(15 * time.Minute)
	if ok, _ := l.Allow(LoginRateLimit, "192.0.2.3:1", "3@example.com"); !ok {
		t.Fatal("expired entries were not reclaimed")
	}
}

func TestRateLimiterConcurrent(t *testing.T) {
	l := NewRateLimiter()
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if ok, _ := l.Allow(LoginRateLimit, fmt.Sprintf("192.0.2.%d:1", i+1), "same@example.com"); ok {
				allowed.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if got := allowed.Load(); got != 5 {
		t.Fatalf("allowed %d concurrent requests; want 5", got)
	}
}
