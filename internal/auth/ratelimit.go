package auth

import (
	"sync"
	"time"
)

// loginLimiter counts failed logins per (username, client IP) and blocks
// further attempts once a key exceeds max failures inside window.
//
// Keying on the pair (not the username alone) means an attacker can't lock
// a real admin out just by spamming bad passwords for "admin" from
// elsewhere, while still slowing down guessing from any one address.
// It is in-memory, so it resets on restart and is per-replica; that's fine
// for a brake on online guessing, which argon2id already makes slow.
type loginLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	now    func() time.Time
	fails  map[string]*failRecord
}

type failRecord struct {
	count int
	first time.Time
}

func newLoginLimiter(max int, window time.Duration) *loginLimiter {
	return &loginLimiter{max: max, window: window, now: time.Now, fails: map[string]*failRecord{}}
}

func limiterKey(username, ip string) string { return username + "\x00" + ip }

// Allowed reports whether another attempt may be made for key.
func (l *loginLimiter) Allowed(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.fails[key]
	if !ok {
		return true
	}
	if l.now().Sub(rec.first) > l.window {
		delete(l.fails, key)
		return true
	}
	return rec.count < l.max
}

// Fail records one failed attempt.
func (l *loginLimiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	rec, ok := l.fails[key]
	if !ok || now.Sub(rec.first) > l.window {
		rec = &failRecord{first: now}
		l.fails[key] = rec
	}
	rec.count++
	// Opportunistic cleanup so the map can't grow without bound.
	if len(l.fails) > 10000 {
		for k, r := range l.fails {
			if now.Sub(r.first) > l.window {
				delete(l.fails, k)
			}
		}
	}
}

// Success clears the counter after a good login.
func (l *loginLimiter) Success(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, key)
}
