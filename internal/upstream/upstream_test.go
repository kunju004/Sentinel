package upstream

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kunju004/Sentinel/internal/config"
)

func newPool(t *testing.T, strategy string, retries int, urls ...string) *Pool {
	t.Helper()
	u := config.Upstream{Name: "p", Strategy: strategy, Retries: retries, RequestTimeout: 2 * time.Second}
	for _, s := range urls {
		u.Targets = append(u.Targets, config.Target{URL: s})
	}
	tr, err := NewTransport(u)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.CloseIdleConnections)
	p, err := NewPool(u, tr)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// deadURL returns a URL whose port is closed, so dialing it fails fast with
// "connection refused" (a dial-phase error).
func deadURL(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return "http://" + addr
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func get(t *testing.T, p *Pool, method string) (*http.Response, error) {
	t.Helper()
	req, _ := http.NewRequest(method, "http://placeholder.invalid/x", nil)
	return p.RoundTrip(req)
}

func TestPick_RoundRobinDistribution(t *testing.T) {
	tests := []struct {
		name string
		down []int // indices to mark unhealthy
		want map[int]int
	}{
		{"all healthy: uniform", nil, map[int]int{0: 300, 1: 300, 2: 300}},
		{"one down: remaining split evenly", []int{1}, map[int]int{0: 450, 2: 450}},
		{"two down: all to survivor", []int{0, 1}, map[int]int{2: 900}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := newPool(t, config.StrategyRoundRobin, 0, "http://a:1", "http://b:1", "http://c:1")
			for _, i := range tc.down {
				p.Targets[i].healthy.Store(false)
			}
			got := map[int]int{}
			for range 900 {
				tg := p.Pick(nil)
				for i, x := range p.Targets {
					if x == tg {
						got[i]++
					}
				}
			}
			for i := range p.Targets {
				if got[i] != tc.want[i] {
					t.Errorf("target %d: got %d picks, want %d (all: %v)", i, got[i], tc.want[i], got)
				}
			}
		})
	}
}

func TestPick_ExcludesTriedAndUnhealthy(t *testing.T) {
	p := newPool(t, config.StrategyRoundRobin, 0, "http://a:1", "http://b:1")
	if got := p.Pick([]*Target{p.Targets[0], p.Targets[1]}); got != nil {
		t.Fatalf("all tried: want nil, got %v", got.Host())
	}
	p.Targets[0].healthy.Store(false)
	for range 10 {
		if got := p.Pick(nil); got != p.Targets[1] {
			t.Fatalf("unhealthy target selected")
		}
	}
	p.Targets[1].healthy.Store(false)
	if p.Pick(nil) != nil || p.AnyHealthy() {
		t.Fatal("expected no healthy target")
	}
}

func TestPick_LeastConn(t *testing.T) {
	p := newPool(t, config.StrategyLeastConn, 0, "http://a:1", "http://b:1", "http://c:1")
	p.Targets[0].inflight.Store(5)
	p.Targets[1].inflight.Store(1)
	p.Targets[2].inflight.Store(3)
	for range 20 {
		if got := p.Pick(nil); got != p.Targets[1] {
			t.Fatalf("want least-loaded target b, got %s", got.Host())
		}
	}
	p.Targets[1].healthy.Store(false)
	if got := p.Pick(nil); got != p.Targets[2] {
		t.Fatalf("with b down want c (3 < 5), got %s", got.Host())
	}
}

func TestPick_LeastConnTiesRotate(t *testing.T) {
	p := newPool(t, config.StrategyLeastConn, 0, "http://a:1", "http://b:1")
	seen := map[*Target]bool{}
	for range 10 {
		seen[p.Pick(nil)] = true
	}
	if len(seen) != 2 {
		t.Fatalf("equal load should spread across targets, saw %d", len(seen))
	}
}

func TestPick_ConcurrentRace(t *testing.T) {
	p := newPool(t, config.StrategyRoundRobin, 0, "http://a:1", "http://b:1", "http://c:1")
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 2000 {
				if g == 0 && i%100 == 0 {
					p.Targets[1].healthy.Store(i%200 == 0) // flap while others pick
				}
				p.Pick(nil)
			}
		}()
	}
	wg.Wait()
}

func TestRoundTrip_FailoverOnDialError(t *testing.T) {
	var hits atomic.Int32
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("ok"))
	}))
	defer live.Close()

	// Dead target first, so round-robin sends every other request there first.
	p := newPool(t, config.StrategyRoundRobin, 1, deadURL(t), live.URL)
	for i := range 20 {
		resp, err := get(t, p, http.MethodGet)
		if err != nil {
			t.Fatalf("request %d: failover should have hidden the dead target: %v", i, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	if hits.Load() != 20 {
		t.Fatalf("live target served %d, want 20", hits.Load())
	}
}

func TestRoundTrip_NoRetryCases(t *testing.T) {
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer live.Close()

	tests := []struct {
		name    string
		method  string
		retries int
	}{
		{"POST is not idempotent", http.MethodPost, 1},
		{"retries disabled", http.MethodGet, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := newPool(t, config.StrategyRoundRobin, tc.retries, deadURL(t), live.URL)
			var failed int
			for range 10 {
				resp, err := get(t, p, tc.method)
				if err != nil {
					failed++
					continue
				}
				resp.Body.Close()
			}
			// Round-robin alternates dead/live, so exactly half hit the dead
			// target first; with no retry those must surface as errors.
			if failed != 5 {
				t.Fatalf("failed=%d, want 5 (no failover permitted)", failed)
			}
		})
	}
}

func TestRoundTrip_DoesNotRetryAfterResponse(t *testing.T) {
	var a, b atomic.Int32
	mk := func(c *atomic.Int32) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
	}
	sa, sb := mk(&a), mk(&b)
	defer sa.Close()
	defer sb.Close()
	p := newPool(t, config.StrategyRoundRobin, 1, sa.URL, sb.URL)
	for range 10 {
		resp, err := get(t, p, http.MethodGet)
		if err != nil || resp.StatusCode != 500 {
			t.Fatalf("want the upstream's 500 passed through, got %v %v", resp, err)
		}
		resp.Body.Close()
	}
	if a.Load() != 5 || b.Load() != 5 {
		t.Fatalf("each target should see each request once: a=%d b=%d", a.Load(), b.Load())
	}
}

func TestRoundTrip_NoHealthy(t *testing.T) {
	p := newPool(t, config.StrategyRoundRobin, 0, "http://a:1")
	p.Targets[0].healthy.Store(false)
	if _, err := get(t, p, http.MethodGet); !errors.Is(err, ErrNoHealthyUpstream) {
		t.Fatalf("want ErrNoHealthyUpstream, got %v", err)
	}
}

func TestRoundTrip_AllDeadReturnsDialError(t *testing.T) {
	p := newPool(t, config.StrategyRoundRobin, 1, deadURL(t), deadURL(t))
	_, err := get(t, p, http.MethodGet)
	if err == nil || !isDialError(err) {
		t.Fatalf("want last dial error after exhausting targets, got %v", err)
	}
}

func TestRoundTrip_InflightReleasedOnClose(t *testing.T) {
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("x")) }))
	defer live.Close()
	p := newPool(t, config.StrategyRoundRobin, 0, live.URL)

	resp, err := get(t, p, http.MethodGet)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Targets[0].Inflight(); got != 1 {
		t.Fatalf("inflight during response = %d, want 1", got)
	}
	resp.Body.Close()
	resp.Body.Close() // double close must not double-decrement
	if got := p.Targets[0].Inflight(); got != 0 {
		t.Fatalf("inflight after close = %d, want 0", got)
	}
}

func TestRoundTrip_DoesNotMutateCallerRequest(t *testing.T) {
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer live.Close()
	p := newPool(t, config.StrategyRoundRobin, 0, live.URL)
	req, _ := http.NewRequest(http.MethodGet, "http://placeholder.invalid/x", nil)
	resp, err := p.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if req.URL.Host != "placeholder.invalid" {
		t.Fatalf("RoundTrip mutated caller's URL: %s", req.URL)
	}
}

func TestHealth_Transitions(t *testing.T) {
	var healthy atomic.Bool
	healthy.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			t.Errorf("probe hit %q", r.URL.Path)
		}
		if !healthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()

	p := newPool(t, config.StrategyRoundRobin, 0, srv.URL)
	p.Health = &config.HealthCheck{Path: "/healthz", Interval: 10 * time.Millisecond, Timeout: 5 * time.Millisecond, UnhealthyThreshold: 2, HealthyThreshold: 2}

	var mu sync.Mutex
	var events []bool
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.StartHealth(ctx, func(_ *Target, h bool) {
		mu.Lock()
		events = append(events, h)
		mu.Unlock()
	})

	time.Sleep(60 * time.Millisecond)
	if !p.Targets[0].Healthy() {
		t.Fatal("healthy endpoint must stay healthy")
	}
	healthy.Store(false)
	eventually(t, "target marked unhealthy", func() bool { return !p.Targets[0].Healthy() })
	healthy.Store(true)
	eventually(t, "target recovered", func() bool { return p.Targets[0].Healthy() })

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 || events[0] != false || events[1] != true {
		t.Fatalf("want exactly [down, up] transitions, got %v", events)
	}
}

func TestHealth_ThresholdPreventsFlapping(t *testing.T) {
	// Fail exactly one probe in every three: with UnhealthyThreshold=2 the
	// target must never be marked down.
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1)%3 == 0 {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	p := newPool(t, config.StrategyRoundRobin, 0, srv.URL)
	p.Health = &config.HealthCheck{Path: "/", Interval: 5 * time.Millisecond, Timeout: 3 * time.Millisecond, UnhealthyThreshold: 2, HealthyThreshold: 2}
	var flips atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.StartHealth(ctx, func(*Target, bool) { flips.Add(1) })
	time.Sleep(150 * time.Millisecond)
	if flips.Load() != 0 || n.Load() < 10 {
		t.Fatalf("flips=%d probes=%d: isolated failures must not flip state", flips.Load(), n.Load())
	}
}

func TestHealth_DeadTargetAndStop(t *testing.T) {
	p := newPool(t, config.StrategyRoundRobin, 0, deadURL(t))
	p.Health = &config.HealthCheck{Path: "/", Interval: 10 * time.Millisecond, Timeout: 5 * time.Millisecond, UnhealthyThreshold: 2, HealthyThreshold: 2}
	ctx, cancel := context.WithCancel(context.Background())
	p.StartHealth(ctx, nil)
	eventually(t, "unreachable target marked down", func() bool { return !p.Targets[0].Healthy() })
	cancel()
}

func TestHealth_NoCheckConfigured(t *testing.T) {
	p := newPool(t, config.StrategyRoundRobin, 0, deadURL(t))
	p.StartHealth(context.Background(), nil) // must be a no-op, not a panic
	time.Sleep(20 * time.Millisecond)
	if !p.Targets[0].Healthy() {
		t.Fatal("without health_check, targets stay optimistic")
	}
}
