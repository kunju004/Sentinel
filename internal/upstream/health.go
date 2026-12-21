package upstream

import (
	"context"
	"io"
	"net/http"
	"time"
)

// StartHealth launches one goroutine per target that probes it every
// Health.Interval until ctx is cancelled. It is a no-op without a health_check.
// onChange (may be nil) is called on every healthy<->unhealthy transition.
//
// Hysteresis: a target flips down after UnhealthyThreshold consecutive
// failures and back up after HealthyThreshold consecutive successes, so a
// single dropped probe cannot make the pool flap. The consecutive counters are
// local variables of the goroutine that owns the target — no locks needed; the
// request path only reads the atomic healthy flag.
func (p *Pool) StartHealth(ctx context.Context, onChange func(t *Target, healthy bool)) {
	if p.Health == nil {
		return
	}
	for _, t := range p.Targets {
		go p.watch(ctx, t, onChange)
	}
}

func (p *Pool) watch(ctx context.Context, t *Target, onChange func(*Target, bool)) {
	hc := p.Health
	client := &http.Client{
		Transport: p.transport,
		Timeout:   hc.Timeout,
		// A redirect from a health endpoint is a signal, not something to follow.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	probeURL := t.URL.JoinPath(hc.Path).String()

	var okRun, failRun int
	ticker := time.NewTicker(hc.Interval)
	defer ticker.Stop()
	for {
		ok := probe(ctx, client, probeURL)
		if ctx.Err() != nil {
			return
		}
		if ok {
			okRun, failRun = okRun+1, 0
		} else {
			okRun, failRun = 0, failRun+1
		}
		switch healthy := t.healthy.Load(); {
		case !healthy && okRun >= hc.HealthyThreshold:
			t.healthy.Store(true)
			if onChange != nil {
				onChange(t, true)
			}
		case healthy && failRun >= hc.UnhealthyThreshold:
			t.healthy.Store(false)
			if onChange != nil {
				onChange(t, false)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// probe reports whether the endpoint answered with a 2xx/3xx status in time.
func probe(ctx context.Context, c *http.Client, u string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false
	}
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	// Drain a bounded amount so the connection can be reused, then close.
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}
