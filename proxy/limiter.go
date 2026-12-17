package proxy

import (
	"sync"
	"time"
)

// AccountConfig holds the sign-up defaults the customer service requires and
// the throttling that protects 4-digit PINs from guessing.
type AccountConfig struct {
	// Sent to the customer service when a customer is created. They must exist
	// there (category and branch IDs, and the staff user ID recorded as creator).
	SignupCategory string
	SignupBranch   string
	SignupAddedBy  string
	// The customer service requires a date of birth; the app does not collect one.
	SignupDob string // yyyy-mm-dd

	// Failed logins allowed per phone number and per client IP within LoginWindow.
	MaxFailuresPerPhone int
	MaxFailuresPerIP    int
	LoginWindow         time.Duration
	// Sign-ups and phone look-ups allowed per client IP / customer within the window.
	MaxSignupsPerIP  int
	MaxLookupsPerMin int
}

func (c *AccountConfig) defaults() {
	if c.SignupCategory == "" {
		c.SignupCategory = "1"
	}
	if c.SignupBranch == "" {
		c.SignupBranch = "1"
	}
	if c.SignupAddedBy == "" {
		c.SignupAddedBy = "1"
	}
	if c.SignupDob == "" {
		c.SignupDob = "2000-01-01"
	}
	if c.MaxFailuresPerPhone <= 0 {
		c.MaxFailuresPerPhone = 5
	}
	if c.MaxFailuresPerIP <= 0 {
		c.MaxFailuresPerIP = 20
	}
	if c.LoginWindow <= 0 {
		c.LoginWindow = 15 * time.Minute
	}
	if c.MaxSignupsPerIP <= 0 {
		c.MaxSignupsPerIP = 10
	}
	if c.MaxLookupsPerMin <= 0 {
		c.MaxLookupsPerMin = 30
	}
}

// limiter counts events per key inside a sliding window. In memory, so each
// gateway instance counts on its own (use a shared store if you run several).
type limiter struct {
	cfg AccountConfig
	mu  sync.Mutex
	m   map[string][]time.Time
	now func() time.Time
}

func newLimiter(cfg AccountConfig) *limiter {
	cfg.defaults()
	return &limiter{cfg: cfg, m: map[string][]time.Time{}, now: time.Now}
}

// prune drops events older than window and returns the live ones.
func (l *limiter) prune(key string, window time.Duration) []time.Time {
	cut := l.now().Add(-window)
	ev := l.m[key]
	i := 0
	for i < len(ev) && !ev[i].After(cut) {
		i++
	}
	ev = ev[i:]
	if len(ev) == 0 {
		delete(l.m, key)
		return nil
	}
	l.m[key] = ev
	return ev
}

// blocked reports whether key already has max or more events in the window.
func (l *limiter) blocked(key string, max int, window time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(key, window)) >= max
}

// add records one event and reports whether the key is now over its limit.
func (l *limiter) add(key string, max int, window time.Duration) (over bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ev := append(l.prune(key, window), l.now())
	l.m[key] = ev
	if len(l.m) > 50000 { // bounded memory: drop expired keys, then give up on the oldest
		for k := range l.m {
			if len(l.prune(k, window)) == 0 {
				delete(l.m, k)
			}
		}
	}
	return len(ev) > max
}

func (l *limiter) reset(key string) {
	l.mu.Lock()
	delete(l.m, key)
	l.mu.Unlock()
}
