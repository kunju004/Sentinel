// Command sentinel-bench measures the gateway: per-layer latency and
// throughput against a direct-to-upstream baseline, and rate-limiter accuracy
// under concurrency. It writes results.json and results.md and exits non-zero
// if a correctness guard fails (limiter accuracy out of tolerance, or request
// errors during load).
//
// Everything runs in ONE process on loopback: the load generator, the
// gateway handler stack under test, and a trivial upstream. All scenarios
// share that setup, so the comparison between them is fair, but absolute
// numbers depend on the machine and include client-side CPU. See README.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type loadRow struct {
	Scenario    string     `json:"scenario"`
	Description string     `json:"description"`
	Conc        int        `json:"concurrency"`
	Median      loadResult `json:"median"`
	RunReqPerS  []float64  `json:"all_runs_req_per_sec"`
}

type report struct {
	Env      envInfo       `json:"environment"`
	Params   params        `json:"params"`
	Load     []loadRow     `json:"load"`
	Accuracy []accuracyRow `json:"limiter_accuracy"`
}

type params struct {
	Window         time.Duration `json:"window_ns"`
	Warmup         time.Duration `json:"warmup_ns"`
	Runs           int           `json:"runs"`
	Conc           []int         `json:"concurrency"`
	AccuracyWindow time.Duration `json:"accuracy_window_ns"`
}

type envInfo struct {
	When       string `json:"when"`
	Commit     string `json:"commit"`
	GoVersion  string `json:"go"`
	OSArch     string `json:"os_arch"`
	CPU        string `json:"cpu"`
	NumCPU     int    `json:"num_cpu"`
	GOMAXPROCS int    `json:"gomaxprocs"`
}

func main() {
	var (
		window   = flag.Duration("duration", 8*time.Second, "measurement window per run")
		warmup   = flag.Duration("warmup", time.Second, "warmup per run (excluded)")
		runs     = flag.Int("runs", 3, "repetitions per scenario; the median run is reported")
		concStr  = flag.String("conc", "1,32", "comma-separated worker counts")
		accDur   = flag.Duration("accuracy-duration", 5*time.Second, "window for each limiter accuracy test")
		out      = flag.String("out", "bench/results", "output directory")
		skipLoad = flag.Bool("skip-load", false, "skip latency/throughput scenarios")
		skipAcc  = flag.Bool("skip-accuracy", false, "skip limiter accuracy tests")
	)
	flag.Parse()

	var concs []int
	for _, s := range strings.Split(*concStr, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || n < 1 {
			fatalf("bad -conc %q", *concStr)
		}
		concs = append(concs, n)
	}
	ctx := context.Background()
	rep := report{
		Env:    detectEnv(),
		Params: params{Window: *window, Warmup: *warmup, Runs: *runs, Conc: concs, AccuracyWindow: *accDur},
	}
	failed := false

	if !*skipLoad {
		fmt.Fprintf(os.Stderr, "load: %d scenarios x %v x %d runs, window %v\n", len(scenarios), concs, *runs, *window)
		upURL, stopUp, err := newUpstream()
		if err != nil {
			fatalf("upstream: %v", err)
		}
		defer stopUp()

		type key struct {
			sc   int
			conc int
		}
		results := map[key][]loadResult{}
		for round := range *runs {
			for _, conc := range concs {
				// Rotate scenario order each round so drift (thermal, noisy
				// neighbours) does not systematically favour one scenario.
				for i := range scenarios {
					si := (i + round) % len(scenarios)
					sc := scenarios[si]
					t, err := sc.setup(ctx, upURL)
					if err != nil {
						fatalf("%s: %v", sc.name, err)
					}
					client := newClient(conc, t.cliTLS)
					res := measure(client, t.url, reqHeaders(), conc, *warmup, *window)
					client.CloseIdleConnections()
					t.stop()
					fmt.Fprintf(os.Stderr, "  round %d  c=%-3d %-28s %9.0f req/s  p50 %-9v p99 %-9v errs %d\n",
						round+1, conc, sc.name, res.Throughput, res.P50.Round(time.Microsecond), res.P99.Round(time.Microsecond), res.Errors)
					results[key{si, conc}] = append(results[key{si, conc}], res)
				}
			}
		}
		for si, sc := range scenarios {
			for _, conc := range concs {
				rs := results[key{si, conc}]
				row := loadRow{Scenario: sc.name, Description: sc.desc, Conc: conc, Median: medianByThroughput(rs)}
				for _, r := range rs {
					row.RunReqPerS = append(row.RunReqPerS, r.Throughput)
					if float64(r.Errors) > 0.001*float64(r.Requests+r.Errors) {
						fmt.Fprintf(os.Stderr, "FAIL: %s c=%d had %d errors in %d requests\n", sc.name, conc, r.Errors, r.Requests)
						failed = true
					}
				}
				rep.Load = append(rep.Load, row)
			}
		}
	}

	if !*skipAcc {
		fmt.Fprintf(os.Stderr, "limiter accuracy: window %v each\n", *accDur)
		add := func(r accuracyRow, err error) {
			if err != nil {
				fatalf("accuracy: %v", err)
			}
			fmt.Fprintf(os.Stderr, "  %-28s workers=%-3d admitted %d / ideal %.0f  (%+.2f%%) pass=%v\n", r.Name, r.Workers, r.Admitted, r.Ideal, r.ErrPct, r.Pass)
			rep.Accuracy = append(rep.Accuracy, r)
			if !r.Pass {
				failed = true
			}
		}
		for _, w := range []int{1, 8, 64} {
			add(limiterSingleKey(1000, 100, w, *accDur), nil)
		}
		add(limiterSingleKey(20000, 2000, 64, *accDur), nil)
		add(limiterManyKeys(50, 10, 1000, 32, *accDur), nil)
		add(httpSingleClient(ctx, 1000, 100, 32, *accDur))
		add(httpPerClientHeader(ctx, 200, 20, 8, *accDur))
	}

	if err := os.MkdirAll(*out, 0o755); err != nil {
		fatalf("%v", err)
	}
	js, _ := json.MarshalIndent(rep, "", "  ")
	must(os.WriteFile(filepath.Join(*out, "results.json"), js, 0o644))
	md := renderMarkdown(rep)
	must(os.WriteFile(filepath.Join(*out, "results.md"), []byte(md), 0o644))
	fmt.Println(md)
	if failed {
		fmt.Fprintln(os.Stderr, "FAILED: see messages above")
		os.Exit(1)
	}
}

func detectEnv() envInfo {
	e := envInfo{
		When: time.Now().UTC().Format("2006-01-02 15:04 UTC"), GoVersion: runtime.Version(),
		OSArch: runtime.GOOS + "/" + runtime.GOARCH, NumCPU: runtime.NumCPU(), GOMAXPROCS: runtime.GOMAXPROCS(0),
		CPU: cpuModel(), Commit: gitCommit(),
	}
	return e
}

func must(err error) {
	if err != nil {
		fatalf("%v", err)
	}
}

func fatalf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(2)
}
