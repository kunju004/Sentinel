// Package upstream implements upstream pools: target selection, health state,
// failover and the http.RoundTripper that ties them together.
//
// Concurrency model: all mutable per-target state (healthy flag, in-flight
// count) and the round-robin cursor are atomics, so the request hot path takes
// no locks. Health-check counters live in the single goroutine that owns each
// target, so they need no synchronization at all.
package upstream

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync/atomic"

	"github.com/kunju004/Sentinel/internal/config"
)

// ErrNoHealthyUpstream is returned when every target is down (or already tried).
var ErrNoHealthyUpstream = errors.New("no healthy upstream")

// Target is one backend instance and its live state.
type Target struct {
	URL      *url.URL
	healthy  atomic.Bool
	inflight atomic.Int64
}

// Healthy reports the current health state.
func (t *Target) Healthy() bool { return t.healthy.Load() }

// Inflight reports requests currently being served by this target.
func (t *Target) Inflight() int64 { return t.inflight.Load() }

// Host is the target's host:port, used as a metrics/log label.
func (t *Target) Host() string { return t.URL.Host }

// Pool is a set of targets plus balancing policy. It implements
// http.RoundTripper: each RoundTrip picks a target and may fail over.
type Pool struct {
	Name    string
	Targets []*Target
	Retries int
	Health  *config.HealthCheck

	strategy  string
	rr        atomic.Uint64
	transport http.RoundTripper
}

// NewPool builds a pool from config. transport is the shared base transport
// used for both proxied requests and health probes (so mTLS applies to both).
func NewPool(u config.Upstream, transport http.RoundTripper) (*Pool, error) {
	if len(u.Targets) == 0 {
		return nil, fmt.Errorf("upstream %q: no targets", u.Name)
	}
	p := &Pool{
		Name:      u.Name,
		Retries:   u.Retries,
		Health:    u.HealthCheck,
		strategy:  u.Strategy,
		transport: transport,
	}
	for _, t := range u.Targets {
		pu, err := url.Parse(t.URL)
		if err != nil {
			return nil, fmt.Errorf("upstream %q: %w", u.Name, err)
		}
		tg := &Target{URL: pu}
		// Optimistic start: targets are assumed healthy until the checker
		// proves otherwise, so the gateway can serve before the first probe.
		tg.healthy.Store(true)
		p.Targets = append(p.Targets, tg)
	}
	return p, nil
}

// AnyHealthy reports whether at least one target is currently healthy.
func (p *Pool) AnyHealthy() bool {
	for _, t := range p.Targets {
		if t.Healthy() {
			return true
		}
	}
	return false
}

func eligible(t *Target, tried []*Target) bool {
	if !t.Healthy() {
		return false
	}
	for _, x := range tried {
		if x == t {
			return false
		}
	}
	return true
}

// Pick chooses a healthy target not in tried, or nil if there is none.
//
// round_robin: pick the (n mod k)-th of the k eligible targets, so traffic
// stays uniform when some targets are down (a naive "skip to next" would hand
// a dead target's whole share to its successor).
// least_conn: fewest in-flight requests; the scan starts at a rotating offset
// so ties are spread rather than always going to the first target.
func (p *Pool) Pick(tried []*Target) *Target {
	n := p.rr.Add(1) - 1
	if p.strategy == config.StrategyLeastConn {
		var best *Target
		var bestLoad int64
		l := uint64(len(p.Targets))
		for i := uint64(0); i < l; i++ {
			t := p.Targets[(n+i)%l]
			if !eligible(t, tried) {
				continue
			}
			if load := t.inflight.Load(); best == nil || load < bestLoad {
				best, bestLoad = t, load
			}
		}
		return best
	}

	count := 0
	for _, t := range p.Targets {
		if eligible(t, tried) {
			count++
		}
	}
	if count == 0 {
		return nil
	}
	want := int(n % uint64(count))
	var last *Target
	for _, t := range p.Targets {
		if !eligible(t, tried) {
			continue
		}
		if want == 0 {
			return t
		}
		want--
		last = t
	}
	// Health flipped between the two passes; fall back to the last eligible.
	return last
}

// SetHealthyForTest forces a target's health state. It exists so tests in
// other packages can build "pool is down" scenarios without running a checker.
func (t *Target) SetHealthyForTest(h bool) { t.healthy.Store(h) }
