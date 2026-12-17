package proxy

import (
	"crypto/sha256"
	"sync"
	"time"
)

// authCache remembers SUCCESSFUL token verifications for a short time so the
// gateway does not call the auth service on every request.
//
// Trade-off: a token revoked or a customer disabled stays usable for up to the
// TTL (default 30s). Failures are never cached, so a bad token is always
// re-checked and a good one is never refused because of an old failure.
//
// Keys are the SHA-256 of the token (the token itself is not kept in memory
// longer than the request). The map is bounded: when full, expired entries are
// purged first, then one arbitrary entry is evicted.
type authCache struct {
	ttl time.Duration
	max int

	mu sync.Mutex
	m  map[[32]byte]cacheEntry
}

type cacheEntry struct {
	customerID string
	expires    time.Time
}

func newAuthCache(ttl time.Duration, max int) *authCache {
	if ttl <= 0 {
		return nil // disabled
	}
	if max <= 0 {
		max = 10000
	}
	return &authCache{ttl: ttl, max: max, m: make(map[[32]byte]cacheEntry)}
}

func (c *authCache) get(token string) (string, bool) {
	if c == nil {
		return "", false
	}
	k := sha256.Sum256([]byte(token))
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	if !ok {
		return "", false
	}
	if !time.Now().Before(e.expires) {
		delete(c.m, k)
		return "", false
	}
	return e.customerID, true
}

func (c *authCache) put(token, customerID string) {
	if c == nil {
		return
	}
	k := sha256.Sum256([]byte(token))
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max {
		for key, e := range c.m {
			if !now.Before(e.expires) {
				delete(c.m, key)
			}
		}
		for key := range c.m {
			if len(c.m) < c.max {
				break
			}
			delete(c.m, key)
		}
	}
	c.m[k] = cacheEntry{customerID: customerID, expires: now.Add(c.ttl)}
}

func (c *authCache) delete(token string) {
	if c == nil {
		return
	}
	k := sha256.Sum256([]byte(token))
	c.mu.Lock()
	delete(c.m, k)
	c.mu.Unlock()
}
