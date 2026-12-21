package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClock lets tests move time deterministically.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTestLimiter(rate float64, burst, maxKeys int) (*Limiter, *fakeClock) {
	c := &fakeClock{t: time.Unix(1_000_000, 0)}
	l := New(rate, burst, maxKeys)
	l.now = c.now
	return l, c
}

func TestAllow_Table(t *testing.T) {
	type step struct {
		advance time.Duration
		key     string
		want    bool
	}
	tests := []struct {
		name  string
		rate  float64
		burst int
		steps []step
	}{
		{"burst then deny", 1, 3, []step{{0, "a", true}, {0, "a", true}, {0, "a", true}, {0, "a", false}}},
		{"refills at rate", 2, 1, []step{
			{0, "a", true}, {0, "a", false},
			{400 * time.Millisecond, "a", false}, // 0.8 tokens
			{100 * time.Millisecond, "a", true},  // 1.0 tokens
			{0, "a", false},
		}},
		{"refill capped at burst", 10, 2, []step{
			{0, "a", true}, {0, "a", true}, {0, "a", false},
			{time.Hour, "a", true}, {0, "a", true}, {0, "a", false}, // only 2, not 36000
		}},
		{"keys are independent", 1, 1, []step{{0, "a", true}, {0, "a", false}, {0, "b", true}, {0, "b", false}}},
		{"fractional rate", 0.5, 1, []step{
			{0, "a", true}, {time.Second, "a", false}, {time.Second, "a", true},
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l, clk := newTestLimiter(tc.rate, tc.burst, 0)
			for i, s := range tc.steps {
				clk.advance(s.advance)
				if got, _ := l.Allow(s.key); got != s.want {
					t.Fatalf("step %d (%+v): got %v want %v", i, s, got, s.want)
				}
			}
		})
	}
}

func TestAllow_RetryAfter(t *testing.T) {
	l, clk := newTestLimiter(4, 1, 0) // one token per 250ms
	l.Allow("a")
	_, ra := l.Allow("a")
	if ra < 240*time.Millisecond || ra > 250*time.Millisecond {
		t.Fatalf("retryAfter=%v, want ~250ms", ra)
	}
	clk.advance(ra)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("request after retryAfter must be allowed")
	}
}

func TestSweep_RemovesOnlyFullBuckets(t *testing.T) {
	l, clk := newTestLimiter(1, 2, 0)
	l.Allow("idle")
	l.Allow("busy")
	l.Allow("busy")
	l.Allow("busy") // empty
	clk.advance(1500 * time.Millisecond)
	l.Sweep()
	// idle: 1+1.5 -> capped full -> removed. busy: 0+1.5 < 2 -> kept.
	if n := l.Len(); n != 1 {
		t.Fatalf("Len=%d after sweep, want 1", n)
	}
	// Removal is lossless: a recreated bucket starts full, same as the swept one.
	if ok, _ := l.Allow("idle"); !ok {
		t.Fatal("swept key must behave as a fresh full bucket")
	}
}

func TestMaxKeys_FailClosedAndRecovers(t *testing.T) {
	l, clk := newTestLimiter(1, 1, numShards) // one slot per shard
	allowed, denied := 0, 0
	for i := range 2000 {
		if ok, _ := l.Allow(string(rune('A'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('0'+i/676))); ok {
			allowed++
		} else {
			denied++
		}
	}
	if l.Len() > numShards {
		t.Fatalf("tracked %d keys, cap is %d", l.Len(), numShards)
	}
	if denied == 0 {
		t.Fatal("expected some new keys to be rejected at capacity")
	}
	// After buckets refill they are swept on demand and new keys fit again.
	clk.advance(10 * time.Second)
	if ok, _ := l.Allow("brand-new-key"); !ok {
		t.Fatal("capacity should recover once idle buckets are reclaimable")
	}
}

// TestAccuracyUnderConcurrency: many goroutines hammer one key for a fixed
// real-time window. The number admitted must be within [burst + rate*T*0.9,
// burst + rate*T*1.1]: never over-admit (limiter is exact up to timer slop),
// never starve.
func TestAccuracyUnderConcurrency(t *testing.T) {
	const rate, burst = 2000.0, 100
	const window = 500 * time.Millisecond
	l := New(rate, burst, 0)

	var allowed atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Since(start) < window {
				if ok, _ := l.Allow("k"); ok {
					allowed.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	ideal := burst + rate*elapsed
	got := float64(allowed.Load())
	if got > ideal*1.02 || got < ideal*0.9 {
		t.Fatalf("admitted %.0f, ideal %.0f (burst %d + %.0f/s * %.3fs)", got, ideal, burst, rate, elapsed)
	}
}

func TestConcurrentManyKeys_Race(t *testing.T) {
	l := New(1000, 10, 0)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 5000 {
				l.Allow(string(rune('a' + (i+g)%50)))
				if i%1000 == 0 {
					l.Sweep()
				}
			}
		}()
	}
	wg.Wait()
}

func TestKeyFor(t *testing.T) {
	req := func(remote string, hdr map[string]string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		return r
	}
	tests := []struct {
		name string
		spec string
		r    *http.Request
		want string
	}{
		{"ipv4", "ip", req("203.0.113.9:5555", nil), "203.0.113.9"},
		{"ip ignores X-Forwarded-For", "ip", req("203.0.113.9:1", map[string]string{"X-Forwarded-For": "1.1.1.1"}), "203.0.113.9"},
		{"ipv6 grouped by /64", "ip", req("[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:80", nil), "2001:db8:1:2::"},
		{"ipv4-mapped ipv6 unmapped", "ip", req("[::ffff:198.51.100.7]:80", nil), "198.51.100.7"},
		{"header present", "header:X-Api-Key", req("203.0.113.9:1", map[string]string{"X-Api-Key": "abc"}), "h:abc"},
		{"header missing falls back to ip", "header:X-Api-Key", req("203.0.113.9:1", nil), "203.0.113.9"},
		{"unparseable remote kept verbatim", "ip", req("weird", nil), "weird"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kf, err := KeyFor(tc.spec)
			if err != nil {
				t.Fatal(err)
			}
			if got := kf(tc.r); got != tc.want {
				t.Fatalf("key=%q want %q", got, tc.want)
			}
		})
	}
	for _, bad := range []string{"", "cookie", "header:"} {
		if _, err := KeyFor(bad); err == nil {
			t.Errorf("KeyFor(%q) should fail", bad)
		}
	}
	// Two addresses in one /64 share a bucket; a different /64 does not.
	kf, _ := KeyFor("ip")
	a := kf(req("[2001:db8:1:2::1]:1", nil))
	b := kf(req("[2001:db8:1:2:ffff::9]:1", nil))
	c := kf(req("[2001:db8:1:3::1]:1", nil))
	if a != b || a == c {
		t.Fatalf("/64 grouping broken: %q %q %q", a, b, c)
	}
}
