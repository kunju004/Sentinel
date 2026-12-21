package main

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kunju004/Sentinel/internal/ratelimit"
)

// accuracyRow is one rate-limiter accuracy measurement.
//
// The token-bucket bound: starting from a full bucket, the number of requests
// admitted over a window T cannot exceed  burst + rate*T  (all tokens present
// at the start, plus everything refilled). Under saturation it should also be
// very close to that bound (the limiter must not under-admit either). So
//
//	error = (admitted - ideal) / ideal,   ideal = burst + rate*T
//
// is the accuracy figure: ~0 is perfect, negative means under-admission.
type accuracyRow struct {
	Name     string        `json:"name"`
	Rate     float64       `json:"rate_per_sec"`
	Burst    int           `json:"burst"`
	Workers  int           `json:"workers"`
	Clients  int           `json:"clients"` // distinct rate-limit keys
	Window   time.Duration `json:"window_ns"`
	Offered  int64         `json:"offered"`
	Admitted int64         `json:"admitted"`
	Ideal    float64       `json:"ideal"`
	ErrPct   float64       `json:"error_pct"`                 // aggregate
	MaxKeyEr float64       `json:"max_key_err_pct,omitempty"` // worst single key (multi-key rows)
	Tol      float64       `json:"tolerance_pct"`
	Pass     bool          `json:"pass"`
}

func finish(r *accuracyRow, ideal float64) {
	r.Ideal = ideal
	r.ErrPct = (float64(r.Admitted) - ideal) / ideal * 100
	worst := math.Abs(r.ErrPct)
	if r.MaxKeyEr != 0 {
		worst = math.Max(worst, math.Abs(r.MaxKeyEr))
	}
	r.Pass = worst <= r.Tol
}

// limiterSingleKey: `workers` goroutines hammer ONE key as fast as they can.
func limiterSingleKey(rate float64, burst, workers int, d time.Duration) accuracyRow {
	l := ratelimit.New(rate, burst, 0)
	row := accuracyRow{Name: "limiter, 1 key", Rate: rate, Burst: burst, Workers: workers, Clients: 1, Window: d, Tol: 2}

	t0 := time.Now()
	var admitted, offered atomic.Int64
	if ok, _ := l.Allow("k"); ok { // prime: bucket is created (full) at t0
		admitted.Add(1)
	}
	offered.Add(1)
	deadline := t0.Add(d)
	var lastNs atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var a, o int64
			var last time.Time
			for {
				now := time.Now()
				if now.After(deadline) {
					break
				}
				last = now
				o++
				if ok, _ := l.Allow("k"); ok {
					a++
				}
			}
			admitted.Add(a)
			offered.Add(o)
			for ns := last.Sub(t0).Nanoseconds(); ; {
				cur := lastNs.Load()
				if ns <= cur || lastNs.CompareAndSwap(cur, ns) {
					break
				}
			}
		}()
	}
	wg.Wait()
	row.Admitted, row.Offered = admitted.Load(), offered.Load()
	finish(&row, float64(burst)+rate*time.Duration(lastNs.Load()).Seconds())
	return row
}

// limiterManyKeys: `workers` goroutines spread load uniformly over `keys`
// clients, each far above its own limit. Checks that every client is held to
// ITS limit independently (per-client fairness), not just the aggregate.
func limiterManyKeys(rate float64, burst, keys, workers int, d time.Duration) accuracyRow {
	l := ratelimit.New(rate, burst, 0)
	row := accuracyRow{Name: fmt.Sprintf("limiter, %d keys", keys), Rate: rate, Burst: burst, Workers: workers, Clients: keys, Window: d,
		// Each client can only admit WHOLE tokens, so at ~85 requests per
		// client one missed token alone is 1.2%: allow for that quantization.
		Tol: 3}
	names := make([]string, keys)
	for i := range names {
		names[i] = fmt.Sprintf("client-%d", i)
	}
	perKey := make([]atomic.Int64, keys)
	var offered atomic.Int64

	t0 := time.Now()
	for i, n := range names { // prime every bucket at ~t0
		if ok, _ := l.Allow(n); ok {
			perKey[i].Add(1)
		}
	}
	deadline := t0.Add(d)
	var lastNs atomic.Int64
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(uint64(w)+1, 0x9e3779b97f4a7c15))
			var o int64
			var last time.Time
			local := make([]int64, keys)
			for {
				now := time.Now()
				if now.After(deadline) {
					break
				}
				last = now
				o++
				i := rng.IntN(keys)
				if ok, _ := l.Allow(names[i]); ok {
					local[i]++
				}
			}
			for i, v := range local {
				perKey[i].Add(v)
			}
			offered.Add(o)
			for ns := last.Sub(t0).Nanoseconds(); ; {
				cur := lastNs.Load()
				if ns <= cur || lastNs.CompareAndSwap(cur, ns) {
					break
				}
			}
		}()
	}
	wg.Wait()
	idealPerKey := float64(burst) + rate*time.Duration(lastNs.Load()).Seconds()
	var total int64
	worst := 0.0
	for i := range perKey {
		a := float64(perKey[i].Load())
		total += perKey[i].Load()
		if e := (a - idealPerKey) / idealPerKey * 100; math.Abs(e) > math.Abs(worst) {
			worst = e
		}
	}
	row.Admitted, row.Offered, row.MaxKeyEr = total, offered.Load(), worst
	finish(&row, idealPerKey*float64(keys))
	return row
}

// httpSingleClient: through the real gateway (TCP, HTTP, full middleware
// chain), `workers` closed-loop clients on one IP hammer a route limited to
// `rate`/s with `burst`.
func httpSingleClient(ctx context.Context, rate float64, burst, workers int, d time.Duration) (accuracyRow, error) {
	row := accuracyRow{Name: "HTTP gateway, 1 client IP", Rate: rate, Burst: burst, Workers: workers, Clients: 1, Window: d, Tol: 5}
	counts, err := hammerHTTP(ctx, rate, burst, "ip", map[string]int{"": workers}, d)
	if err != nil {
		return row, err
	}
	c := counts[""]
	row.Admitted, row.Offered = c.ok, c.ok+c.limited
	finish(&row, float64(burst)+rate*c.window.Seconds())
	return row, nil
}

// httpPerClientHeader: 4 distinct API keys (rate limit key = header), each
// with its own workers. Every key must get ITS OWN `rate`/`burst`, regardless
// of what the others do.
func httpPerClientHeader(ctx context.Context, rate float64, burst, workersPerKey int, d time.Duration) (accuracyRow, error) {
	const nkeys = 4
	row := accuracyRow{Name: "HTTP gateway, 4 API keys", Rate: rate, Burst: burst, Workers: workersPerKey * nkeys, Clients: nkeys, Window: d, Tol: 5}
	keys := map[string]int{}
	for i := range nkeys {
		keys[fmt.Sprintf("key-%d", i)] = workersPerKey
	}
	counts, err := hammerHTTP(ctx, rate, burst, "header:X-Api-Key", keys, d)
	if err != nil {
		return row, err
	}
	var total int64
	var offered int64
	worst := 0.0
	var win time.Duration
	for _, c := range counts {
		win = max(win, c.window)
	}
	idealPerKey := float64(burst) + rate*win.Seconds()
	for _, c := range counts {
		total += c.ok
		offered += c.ok + c.limited
		if e := (float64(c.ok) - idealPerKey) / idealPerKey * 100; math.Abs(e) > math.Abs(worst) {
			worst = e
		}
	}
	row.Admitted, row.Offered, row.MaxKeyEr = total, offered, worst
	finish(&row, idealPerKey*nkeys)
	return row, nil
}

type httpCount struct {
	ok, limited, other int64
	window             time.Duration
}

// hammerHTTP spins up upstream + gateway with one rate-limited route and
// drives it; workers maps API-key value ("" = no header) to worker count.
func hammerHTTP(ctx context.Context, rate float64, burst int, keySpec string, workers map[string]int, d time.Duration) (map[string]*httpCount, error) {
	upURL, stopUp, err := newUpstream()
	if err != nil {
		return nil, err
	}
	defer stopUp()
	route := fmt.Sprintf(`{name: api, upstream: u, match: {path_prefix: "/api/"}, rate_limit: {rate: %v, burst: %d, key: "%s"}}`, rate, burst, keySpec)
	cfg, err := parseCfg(upURL, route)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	h, err := buildGateway(ctx, cfg, layerGateway)
	if err != nil {
		return nil, err
	}
	addr, stopGW, err := startServer(h, nil)
	if err != nil {
		return nil, err
	}
	defer stopGW()

	total := 0
	for _, n := range workers {
		total += n
	}
	client := newClient(total, nil)
	defer client.CloseIdleConnections()
	url := "http://" + addr + reqPath

	counts := map[string]*httpCount{}
	for k := range workers {
		counts[k] = &httpCount{}
	}
	t0 := time.Now()
	deadline := t0.Add(d)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for key, n := range workers {
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var ok, lim, oth int64
				var last time.Time
				for time.Now().Before(deadline) {
					req, _ := http.NewRequest(http.MethodGet, url, nil)
					if key != "" {
						req.Header.Set("X-Api-Key", key)
					}
					resp, err := client.Do(req)
					last = time.Now()
					if err != nil {
						oth++
						continue
					}
					resp.Body.Close()
					switch resp.StatusCode {
					case http.StatusOK:
						ok++
					case http.StatusTooManyRequests:
						lim++
					default:
						oth++
					}
				}
				mu.Lock()
				c := counts[key]
				c.ok, c.limited, c.other = c.ok+ok, c.limited+lim, c.other+oth
				c.window = max(c.window, last.Sub(t0))
				mu.Unlock()
			}()
		}
	}
	wg.Wait()
	for k, c := range counts {
		if c.other != 0 {
			return nil, fmt.Errorf("key %q: %d unexpected responses/errors", k, c.other)
		}
	}
	return counts, nil
}
