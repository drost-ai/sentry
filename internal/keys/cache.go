package keys

import (
	"container/list"
	"context"
	"crypto/sha256"
	"sync"
	"time"
)

// Cache keeps unwrapped payload keys in process memory, bounded by entries
// and age (docs/e03-custody-contract.md section 8.2). It is keyed by the
// wrapped key and its binding, so a cached key is returned only for the
// exact wrapped value and binding it was unwrapped for. Cached keys live
// in process memory (and so can reach swap or a core dump); nothing is
// written to disk and zeroization on eviction is not guaranteed by Go.
type Cache struct {
	Provider
	max     int
	ttl     time.Duration
	now     func() time.Time
	mu      sync.Mutex
	order   *list.List
	entries map[[32]byte]*list.Element
	hits    uint64
	misses  uint64
}

type cacheEntry struct {
	key   [32]byte
	dek   []byte
	added time.Time
}

// NewCache wraps p with a cache of at most max keys kept at most ttl.
// max == 0 disables caching.
func NewCache(p Provider, max int, ttl time.Duration) *Cache {
	return &Cache{Provider: p, max: max, ttl: ttl, now: time.Now, order: list.New(), entries: map[[32]byte]*list.Element{}}
}

func cacheKey(w WrappedKey, b Binding) [32]byte {
	h := sha256.New()
	h.Write([]byte(w.Provider + "\x00" + w.KeyRef + "\x00" + w.Version + "\x00"))
	h.Write(w.Ciphertext)
	h.Write([]byte{0})
	h.Write(b.canonical())
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

// Unwrap returns a cached key or unwraps through the provider.
func (c *Cache) Unwrap(ctx context.Context, w WrappedKey, b Binding) ([]byte, error) {
	if c.max <= 0 {
		return c.Provider.Unwrap(ctx, w, b)
	}
	k := cacheKey(w, b)
	c.mu.Lock()
	if el, ok := c.entries[k]; ok {
		e := el.Value.(*cacheEntry)
		if c.now().Sub(e.added) < c.ttl {
			c.order.MoveToFront(el)
			c.hits++
			dek := append([]byte(nil), e.dek...)
			c.mu.Unlock()
			return dek, nil
		}
		c.order.Remove(el)
		delete(c.entries, k)
	}
	c.misses++
	c.mu.Unlock()
	dek, err := c.Provider.Unwrap(ctx, w, b)
	if err != nil {
		return nil, err
	}
	c.put(k, dek)
	return dek, nil
}

// GenerateDataKey generates through the provider and caches the result.
func (c *Cache) GenerateDataKey(ctx context.Context, b Binding) ([]byte, WrappedKey, error) {
	dek, w, err := c.Provider.GenerateDataKey(ctx, b)
	if err == nil && c.max > 0 {
		c.put(cacheKey(w, b), dek)
	}
	return dek, w, err
}

func (c *Cache) put(k [32]byte, dek []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[k]; ok {
		c.order.Remove(el)
	}
	c.entries[k] = c.order.PushFront(&cacheEntry{key: k, dek: append([]byte(nil), dek...), added: c.now()})
	for c.order.Len() > c.max {
		el := c.order.Back()
		e := el.Value.(*cacheEntry)
		clear(e.dek)
		c.order.Remove(el)
		delete(c.entries, e.key)
	}
}

// Purge drops every cached key (operators rotating or revoking access).
func (c *Cache) Purge() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, el := range c.entries {
		clear(el.Value.(*cacheEntry).dek)
	}
	c.order.Init()
	c.entries = map[[32]byte]*list.Element{}
}

// Stats reports cache hits, misses and size.
func (c *Cache) Stats() (hits, misses uint64, size int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses, c.order.Len()
}
