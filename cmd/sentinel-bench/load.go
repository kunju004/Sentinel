package main

import (
	"io"
	"math"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// loadResult is one measured run of one scenario at one concurrency.
type loadResult struct {
	Requests   int           `json:"requests"`
	Errors     int           `json:"errors"` // transport errors or non-200 responses
	Duration   time.Duration `json:"duration_ns"`
	Throughput float64       `json:"req_per_sec"`
	P50        time.Duration `json:"p50_ns"`
	P95        time.Duration `json:"p95_ns"`
	P99        time.Duration `json:"p99_ns"`
	P999       time.Duration `json:"p999_ns"`
	Max        time.Duration `json:"max_ns"`
	Mean       time.Duration `json:"mean_ns"`
}

// measure drives `conc` closed-loop workers (each sends the next request as
// soon as the previous response is fully read) against url.
//
// Method: a warmup period (excluded) fills connection pools and warms caches;
// then workers record the exact latency of every request that STARTS inside
// the measurement window. All latencies are kept and sorted, so percentiles
// are exact, not histogram-interpolated.
func measure(client *http.Client, url string, hdr http.Header, conc int, warmup, window time.Duration) loadResult {
	var recording, stop atomic.Bool
	lat := make([][]time.Duration, conc)
	errs := make([]int, conc)
	var wg sync.WaitGroup

	for w := range conc {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]time.Duration, 0, 1<<14)
			nerr := 0
			for !stop.Load() {
				rec := recording.Load()
				req, _ := http.NewRequest(http.MethodGet, url, nil)
				req.Header = hdr.Clone()
				t0 := time.Now()
				resp, err := client.Do(req)
				ok := err == nil
				if ok {
					// Reading to EOF is part of the request: it is what a real
					// client must do before the connection can be reused.
					_, cerr := io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					ok = cerr == nil && resp.StatusCode == http.StatusOK
				}
				d := time.Since(t0)
				if !rec {
					continue
				}
				if ok {
					local = append(local, d)
				} else {
					nerr++
				}
			}
			lat[w], errs[w] = local, nerr
		}()
	}

	time.Sleep(warmup)
	start := time.Now()
	recording.Store(true)
	time.Sleep(window)
	stop.Store(true)
	wg.Wait()
	elapsed := time.Since(start)

	var all []time.Duration
	nerr := 0
	for w := range conc {
		all = append(all, lat[w]...)
		nerr += errs[w]
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	r := loadResult{Requests: len(all), Errors: nerr, Duration: elapsed}
	if len(all) == 0 {
		return r
	}
	var sum time.Duration
	for _, d := range all {
		sum += d
	}
	r.Throughput = float64(len(all)) / elapsed.Seconds()
	r.P50, r.P95, r.P99, r.P999 = pct(all, .50), pct(all, .95), pct(all, .99), pct(all, .999)
	r.Max, r.Mean = all[len(all)-1], sum/time.Duration(len(all))
	return r
}

// pct is the nearest-rank percentile of a sorted slice.
func pct(sorted []time.Duration, p float64) time.Duration {
	i := int(math.Ceil(p*float64(len(sorted)))) - 1
	return sorted[max(0, min(i, len(sorted)-1))]
}

// medianByThroughput returns the run with the median req/s (lower-middle for
// an even count), so a single noisy run cannot define the headline number.
func medianByThroughput(runs []loadResult) loadResult {
	s := append([]loadResult(nil), runs...)
	sort.Slice(s, func(i, j int) bool { return s[i].Throughput < s[j].Throughput })
	return s[(len(s)-1)/2]
}
