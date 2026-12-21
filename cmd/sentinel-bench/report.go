package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func cpuModel() string {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "model name") {
				if _, v, ok := strings.Cut(l, ":"); ok {
					return strings.TrimSpace(v)
				}
			}
		}
	}
	return runtime.GOARCH
}

func gitCommit() string {
	out, err := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	c := strings.TrimSpace(string(out))
	// Results must say if they were produced from uncommitted code. Previous
	// results are excluded so re-running the benchmark does not mark itself dirty.
	if st, err := exec.Command("git", "status", "--porcelain", "--", ".", ":(exclude)bench/results").Output(); err == nil && len(bytes.TrimSpace(st)) > 0 {
		c += "-dirty"
	}
	return c
}

func fmtDur(d time.Duration) string {
	if d < time.Millisecond {
		return fmt.Sprintf("%d µs", d.Microseconds())
	}
	return fmt.Sprintf("%.2f ms", float64(d)/float64(time.Millisecond))
}

func renderMarkdown(r report) string {
	var b bytes.Buffer
	e := r.Env
	fmt.Fprintf(&b, "_Measured %s at commit `%s` — %s, %s, %d logical CPUs, GOMAXPROCS=%d, %s._\n\n",
		e.When, e.Commit, e.CPU, e.OSArch, e.NumCPU, e.GOMAXPROCS, e.GoVersion)

	if len(r.Load) > 0 {
		fmt.Fprintf(&b, "### Latency and throughput\n\n")
		fmt.Fprintf(&b, "%v measurement window after %v warmup; median of %d runs (by req/s); exact percentiles over every request.\n\n",
			r.Params.Window, r.Params.Warmup, r.Params.Runs)
		fmt.Fprintf(&b, "| Scenario | Workers | req/s | p50 | p95 | p99 | p99.9 | max | errors |\n|---|--:|--:|--:|--:|--:|--:|--:|--:|\n")
		for _, row := range r.Load {
			m := row.Median
			fmt.Fprintf(&b, "| %s | %d | %.0f | %s | %s | %s | %s | %s | %d |\n",
				row.Scenario, row.Conc, m.Throughput, fmtDur(m.P50), fmtDur(m.P95), fmtDur(m.P99), fmtDur(m.P999), fmtDur(m.Max), m.Errors)
		}

		fmt.Fprintf(&b, "\n### Gateway overhead vs direct-to-upstream\n\n")
		fmt.Fprintf(&b, "| Scenario | Workers | Δ p50 | Δ p95 | Δ p99 | Throughput vs direct |\n|---|--:|--:|--:|--:|--:|\n")
		base := map[int]loadResult{}
		for _, row := range r.Load {
			if row.Scenario == "direct" {
				base[row.Conc] = row.Median
			}
		}
		for _, row := range r.Load {
			if row.Scenario == "direct" {
				continue
			}
			d, ok := base[row.Conc]
			if !ok || d.Throughput == 0 {
				continue
			}
			m := row.Median
			fmt.Fprintf(&b, "| %s | %d | %s | %s | %s | %.0f%% |\n", row.Scenario, row.Conc,
				signed(m.P50-d.P50), signed(m.P95-d.P95), signed(m.P99-d.P99), m.Throughput/d.Throughput*100)
		}
		fmt.Fprintf(&b, "\nScenarios:\n\n")
		seen := map[string]bool{}
		for _, row := range r.Load {
			if !seen[row.Scenario] {
				seen[row.Scenario] = true
				fmt.Fprintf(&b, "- `%s` — %s\n", row.Scenario, row.Description)
			}
		}
	}

	if len(r.Accuracy) > 0 {
		fmt.Fprintf(&b, "\n### Rate-limiter accuracy under concurrency\n\n")
		fmt.Fprintf(&b, "Each client is offered far more load than its limit for %v. `ideal = burst + rate × T` is the most a token bucket can admit; "+
			"error is (admitted − ideal) / ideal.\n\n", r.Params.AccuracyWindow)
		fmt.Fprintf(&b, "| Test | Limit (rate / burst) | Workers | Clients | Offered | Admitted | Ideal | Error | Worst single client | Tolerance | |\n|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|---|\n")
		for _, a := range r.Accuracy {
			worst := "—"
			if a.MaxKeyEr != 0 {
				worst = fmt.Sprintf("%+.2f%%", a.MaxKeyEr)
			}
			mark := "pass"
			if !a.Pass {
				mark = "**FAIL**"
			}
			fmt.Fprintf(&b, "| %s | %.0f/s / %d | %d | %d | %d | %d | %.0f | %+.2f%% | %s | ±%.0f%% | %s |\n",
				a.Name, a.Rate, a.Burst, a.Workers, a.Clients, a.Offered, a.Admitted, a.Ideal, a.ErrPct, worst, a.Tol, mark)
		}
	}
	return b.String()
}

func signed(d time.Duration) string {
	if d < 0 {
		return "−" + fmtDur(-d)
	}
	return "+" + fmtDur(d)
}
