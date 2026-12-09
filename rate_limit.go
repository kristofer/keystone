package main

import (
	"crypto/sha256"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// RateLimitKind identifies the independently limited browser action.
type RateLimitKind uint8

const (
	LoginRateLimit RateLimitKind = iota
	ForgotPasswordRateLimit
	GitHubStartRateLimit // limited per IP only; callers pass a fixed account
	SignupRateLimit
)

type rateLimitPolicy struct {
	ipLimit, accountLimit int
	window                time.Duration
}

func rateLimitPolicyFor(kind RateLimitKind) (rateLimitPolicy, bool) {
	switch kind {
	case LoginRateLimit:
		return rateLimitPolicy{20, 5, 15 * time.Minute}, true
	case ForgotPasswordRateLimit:
		return rateLimitPolicy{10, 3, time.Hour}, true
	case GitHubStartRateLimit:
		return rateLimitPolicy{30, 1 << 30, 15 * time.Minute}, true
	case SignupRateLimit:
		return rateLimitPolicy{10, 3, time.Hour}, true
	default:
		return rateLimitPolicy{}, false
	}
}

type rateLimitKey[T comparable] struct {
	kind  RateLimitKind
	value T
}

type rateLimitCounter struct {
	count   int
	expires time.Time
}

// RateLimiter is an in-process fixed-window limiter. Create one with
// NewRateLimiter and share it across requests; it is safe for concurrent use.
// Each dimension has a bounded table. When a table is full, new keys are
// rejected until an entry expires rather than evicting an active limit.
type RateLimiter struct {
	mu         sync.Mutex
	ips        map[rateLimitKey[netip.Addr]]rateLimitCounter
	accounts   map[rateLimitKey[[sha256.Size]byte]]rateLimitCounter
	maxEntries int
	now        func() time.Time
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{
		ips:        make(map[rateLimitKey[netip.Addr]]rateLimitCounter),
		accounts:   make(map[rateLimitKey[[sha256.Size]byte]]rateLimitCounter),
		maxEntries: 10000,
		now:        time.Now,
	}
}

// Allow records an attempt against both IP and account limits, even when one
// rejects it. remoteAddr must be the connection's RemoteAddr, never a proxy
// header; an IP:port or bare IP is accepted. Accounts are trimmed and
// lowercased. Empty or over-320-byte accounts, invalid IPs and unknown kinds
// are rejected without recording an attempt. A rejection returns a positive
// retry delay, except for invalid input, which returns zero.
//
// The limits are 20/IP and 5/account per 15 minutes for login, and 10/IP and
// 3/account per hour for forgot-password. Windows begin with the first attempt.
func (l *RateLimiter) Allow(kind RateLimitKind, remoteAddr, account string) (bool, time.Duration) {
	policy, ok := rateLimitPolicyFor(kind)
	if !ok {
		return false, 0
	}
	addrPort, err := netip.ParseAddrPort(remoteAddr)
	var ip netip.Addr
	if err == nil {
		ip = addrPort.Addr()
	} else {
		ip, err = netip.ParseAddr(remoteAddr)
		if err != nil {
			return false, 0
		}
	}
	ip = ip.Unmap().WithZone("")
	account = strings.TrimSpace(account)
	if len(account) == 0 || len(account) > 320 {
		return false, 0
	}
	accountHash := sha256.Sum256([]byte(strings.ToLower(account)))

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	ipWait := countRateLimit(l.ips, rateLimitKey[netip.Addr]{kind, ip}, policy.ipLimit, policy.window, now, l.maxEntries)
	accountWait := countRateLimit(l.accounts, rateLimitKey[[sha256.Size]byte]{kind, accountHash}, policy.accountLimit, policy.window, now, l.maxEntries)
	if accountWait > ipWait {
		ipWait = accountWait
	}
	return ipWait == 0, ipWait
}

// countRateLimit returns zero when this attempt fits or the time until a
// retry can succeed. Expired entries are swept only when capacity is reached.
func countRateLimit[K comparable](table map[K]rateLimitCounter, key K, limit int, window time.Duration, now time.Time, capacity int) time.Duration {
	counter, exists := table[key]
	if exists && !now.Before(counter.expires) {
		delete(table, key)
		exists = false
	}
	if !exists {
		if len(table) >= capacity {
			var earliest time.Time
			for k, c := range table {
				if !now.Before(c.expires) {
					delete(table, k)
				} else if earliest.IsZero() || c.expires.Before(earliest) {
					earliest = c.expires
				}
			}
			if len(table) >= capacity {
				return earliest.Sub(now)
			}
		}
		counter = rateLimitCounter{expires: now.Add(window)}
	}
	if counter.count >= limit {
		return counter.expires.Sub(now)
	}
	counter.count++
	table[key] = counter
	return 0
}
