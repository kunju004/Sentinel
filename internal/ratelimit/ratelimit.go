// Package ratelimit implements a keyed token-bucket limiter.
//
// Algorithm: each key owns a bucket holding up to `burst` tokens that refills
// continuously at `rate` tokens/second. A request costs one token. Refill is
// computed lazily at request time (tokens += elapsed*rate, capped at burst),
// so there is no per-bucket timer or goroutine.
//
// Concurrency: keys are spread over 64 shards by an FNV-1a hash; each shard
// has its own mutex and map. The critical section is a map lookup plus a few
// float operations, so contention is low and there is no global lock.
//
// Memory: a bucket that has refilled to full is indistinguishable from "no
// bucket" (a new key starts full), so Sweep deletes full buckets losslessly.
// A hard cap on tracked keys bounds memory when callers control the key
// (e.g. a header); at the cap, new keys are rejected (fail closed).
package ratelimit

import (
	"context"
	"sync"
	"time"
)

const (
	numShards = 64
	// DefaultMaxKeys bounds tracked keys across all shards.
	DefaultMaxKeys = 1 << 18
)

type bucket struct {
	tokens float64
	last   time.Time
}

type shard struct {
	mu sync.Mutex
	m  map[string]*bucket
}

// Limiter is safe for concurrent use.
type Limiter struct {
	rate, burst float64
	maxPerShard int
	now         func() time.Time // injectable for tests
	shards      [numShards]shard
}

// New returns a limiter allowing `rate` requests/second per key with bursts up
// to `burst`. maxKeys <= 0 selects DefaultMaxKeys.
func New(rate float64, burst int, maxKeys int) *Limiter {
	if maxKeys <= 0 {
		maxKeys = DefaultMaxKeys
	}
	l := &Limiter{
		rate:        rate,
		burst:       float64(burst),
		maxPerShard: max(maxKeys/numShards, 1),
		now:         time.Now,
	}
	for i := range l.shards {
		l.shards[i].m = make(map[string]*bucket)
	}
	return l
}

// Allow consumes one token for key. If none is available it returns false and
// how long until one will be.
func (l *Limiter) Allow(key string) (ok bool, retryAfter time.Duration) {
	now := l.now()
	s := &l.shards[fnv1a(key)%numShards]
	s.mu.Lock()
	defer s.mu.Unlock()

	b, found := s.m[key]
	if !found {
		if len(s.m) >= l.maxPerShard {
			l.sweepLocked(s, now)
			if len(s.m) >= l.maxPerShard {
				return false, time.Second // at capacity: fail closed
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		s.m[key] = b
	} else if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens = min(l.burst, b.tokens+el*l.rate)
		b.last = now
	}

	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
}

// Len reports the number of tracked keys.
func (l *Limiter) Len() int {
	n := 0
	for i := range l.shards {
		s := &l.shards[i]
		s.mu.Lock()
		n += len(s.m)
		s.mu.Unlock()
	}
	return n
}

// Sweep removes buckets that have refilled to full.
func (l *Limiter) Sweep() {
	now := l.now()
	for i := range l.shards {
		s := &l.shards[i]
		s.mu.Lock()
		l.sweepLocked(s, now)
		s.mu.Unlock()
	}
}

func (l *Limiter) sweepLocked(s *shard, now time.Time) {
	for k, b := range s.m {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(s.m, k)
		}
	}
}

// Run sweeps every interval until ctx is cancelled.
func (l *Limiter) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.Sweep()
		}
	}
}

// fnv1a is the 32-bit FNV-1a hash, inlined to avoid the allocation that
// hash/fnv's interface-based API would cost on every request.
func fnv1a(s string) uint32 {
	h := uint32(2166136261)
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return h
}
