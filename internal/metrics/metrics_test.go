package metrics

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/kunju004/Sentinel/internal/config"
	"github.com/kunju004/Sentinel/internal/middleware"
	"github.com/kunju004/Sentinel/internal/upstream"
)

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("scrape status %d", rec.Code)
	}
	return rec.Body.String()
}

func newPools(t *testing.T) map[string]*upstream.Pool {
	t.Helper()
	cfg, err := config.Parse([]byte(`
upstreams: [{name: api, targets: [{url: "http://10.0.0.1:80"}, {url: "http://10.0.0.2:80"}]}]
routes: [{name: r, upstream: api}]`))
	if err != nil {
		t.Fatal(err)
	}
	pools, err := upstream.BuildPools(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return pools
}

func TestEnd_LabelsAndValues(t *testing.T) {
	m := New(nil)
	obs := []middleware.Observation{
		{Route: "api", Method: "GET", Status: 200, Duration: 3 * time.Millisecond},
		{Route: "api", Method: "GET", Status: 200, Duration: 4 * time.Millisecond},
		{Route: "api", Method: "POST", Status: 502, Duration: time.Millisecond},
		{Route: "", Method: "GET", Status: 404, Duration: time.Millisecond},
		{Route: "api", Method: "BREW", Status: 200, Duration: time.Millisecond}, // clamped
		{Route: "api", Method: "GET", Status: 429, Blocked: "rate_limit"},
		{Route: "api", Method: "GET", Status: 403, Blocked: "sqli:union_select"},
		{Route: "api", Method: "GET", Status: 403, Blocked: "path_traversal:dotdot_segment"},
		{Route: "api", Method: "POST", Status: 413, Blocked: "inspect:body_too_large"},
	}
	for _, o := range obs {
		m.Begin()
		m.End(o)
	}
	out := scrape(t, m)
	want := []string{
		`sentinel_requests_total{code="200",method="GET",route="api"} 2`,
		`sentinel_requests_total{code="502",method="POST",route="api"} 1`,
		`sentinel_requests_total{code="404",method="GET",route="none"} 1`,
		`sentinel_requests_total{code="200",method="other",route="api"} 1`,
		`sentinel_blocked_total{reason="rate_limit",route="api",rule="none"} 1`,
		`sentinel_blocked_total{reason="sqli",route="api",rule="union_select"} 1`,
		`sentinel_blocked_total{reason="path_traversal",route="api",rule="dotdot_segment"} 1`,
		`sentinel_blocked_total{reason="inspect",route="api",rule="body_too_large"} 1`,
		`sentinel_requests_in_flight 0`,
		`sentinel_request_duration_seconds_count{route="api"} 8`,
	}
	for _, w := range want {
		if !strings.Contains(out, w+"\n") {
			t.Errorf("missing line %q", w)
		}
	}
	if strings.Contains(out, "BREW") {
		t.Error("raw client method leaked into labels")
	}
}

func TestHistogram_BucketsResolveSubMillisecond(t *testing.T) {
	m := New(nil)
	m.Begin()
	m.End(middleware.Observation{Route: "r", Method: "GET", Status: 200, Duration: 700 * time.Microsecond})
	out := scrape(t, m)
	// 0.7ms must land in the le=0.001 bucket and NOT in le=0.0005.
	if !strings.Contains(out, `sentinel_request_duration_seconds_bucket{route="r",le="0.0005"} 0`) ||
		!strings.Contains(out, `sentinel_request_duration_seconds_bucket{route="r",le="0.001"} 1`) {
		t.Fatalf("sub-ms buckets not resolving:\n%s", grep(out, "duration_seconds_bucket"))
	}
}

func TestInFlightGauge(t *testing.T) {
	m := New(nil)
	m.Begin()
	m.Begin()
	if !strings.Contains(scrape(t, m), "sentinel_requests_in_flight 2\n") {
		t.Fatal("expected 2 in flight")
	}
	m.End(middleware.Observation{Method: "GET", Status: 200})
	m.End(middleware.Observation{Method: "GET", Status: 200})
	if !strings.Contains(scrape(t, m), "sentinel_requests_in_flight 0\n") {
		t.Fatal("expected 0 in flight")
	}
}

// Whatever a client sends, the number of series is bounded by our own enums.
func TestCardinalityBounded(t *testing.T) {
	m := New(nil)
	for i := range 5000 {
		m.Begin()
		m.End(middleware.Observation{
			Route: "api", Method: fmt.Sprintf("M%d", i), Status: 200,
		})
	}
	series := 0
	for _, l := range strings.Split(scrape(t, m), "\n") {
		if strings.HasPrefix(l, "sentinel_requests_total{") {
			series++
		}
	}
	if series != 1 {
		t.Fatalf("5000 distinct methods produced %d series, want 1 (\"other\")", series)
	}
}

func TestPoolCollector_ReflectsLiveState(t *testing.T) {
	pools := newPools(t)
	m := New(pools)
	out := scrape(t, m)
	if !strings.Contains(out, `sentinel_upstream_healthy{target="10.0.0.1:80",upstream="api"} 1`) {
		t.Fatalf("healthy gauge missing:\n%s", grep(out, "upstream_healthy"))
	}
	pools["api"].Targets[1].SetHealthyForTest(false)
	m.HealthChanged("api", "10.0.0.2:80", false)
	out = scrape(t, m)
	for _, w := range []string{
		`sentinel_upstream_healthy{target="10.0.0.2:80",upstream="api"} 0`,
		`sentinel_upstream_healthy{target="10.0.0.1:80",upstream="api"} 1`,
		`sentinel_upstream_health_transitions_total{target="10.0.0.2:80",to="down",upstream="api"} 1`,
	} {
		if !strings.Contains(out, w+"\n") {
			t.Errorf("missing %q", w)
		}
	}
}

func TestRuntimeCollectorsPresent(t *testing.T) {
	out := scrape(t, New(nil))
	for _, w := range []string{"go_goroutines", "process_resident_memory_bytes"} {
		if !strings.Contains(out, w) {
			t.Errorf("%s not exposed (dashboard uses it)", w)
		}
	}
}

// TestDashboardMatchesExposedMetrics guards against drift: every metric the
// Grafana dashboard queries must actually be exposed by the gateway, and the
// JSON must be structurally sane.
func TestDashboardMatchesExposedMetrics(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/grafana/dashboards/sentinel.json")
	if err != nil {
		t.Fatal(err)
	}
	var dash struct {
		UID    string `json:"uid"`
		Panels []struct {
			ID      int    `json:"id"`
			Title   string `json:"title"`
			Targets []struct {
				Expr string `json:"expr"`
			} `json:"targets"`
		} `json:"panels"`
		Templating struct {
			List []struct {
				Definition string `json:"definition"`
			} `json:"list"`
		} `json:"templating"`
	}
	if err := json.Unmarshal(raw, &dash); err != nil {
		t.Fatalf("dashboard is not valid JSON: %v", err)
	}
	if dash.UID == "" || len(dash.Panels) < 10 {
		t.Fatalf("dashboard looks wrong: uid=%q panels=%d", dash.UID, len(dash.Panels))
	}

	// Populate every metric family so Gather() lists them all.
	pools := newPools(t)
	m := New(pools)
	m.Begin()
	m.End(middleware.Observation{Route: "r", Method: "GET", Status: 200, Duration: time.Millisecond, Blocked: "sqli:x"})
	m.HealthChanged("api", "10.0.0.1:80", true)
	fams, err := m.Registry().Gather()
	if err != nil {
		t.Fatal(err)
	}
	exposed := map[string]bool{}
	for _, f := range fams {
		exposed[f.GetName()] = true
	}

	nameRE := regexp.MustCompile(`\b((?:sentinel|go|process)_[a-z_]+)\b`)
	ids := map[int]bool{}
	used := map[string]bool{}
	var exprs []string
	for _, p := range dash.Panels {
		if ids[p.ID] {
			t.Errorf("duplicate panel id %d", p.ID)
		}
		ids[p.ID] = true
		for _, tg := range p.Targets {
			exprs = append(exprs, tg.Expr)
		}
	}
	for _, v := range dash.Templating.List {
		exprs = append(exprs, v.Definition)
	}
	for _, e := range exprs {
		for _, mm := range nameRE.FindAllStringSubmatch(e, -1) {
			base := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(mm[1], "_bucket"), "_sum"), "_count")
			used[base] = true
			if !exposed[base] {
				t.Errorf("dashboard queries %q (in %q) but the gateway does not expose it", mm[1], e)
			}
		}
	}
	// And the headline metrics are actually used, so the check is not vacuous.
	for _, must := range []string{"sentinel_requests_total", "sentinel_request_duration_seconds", "sentinel_blocked_total", "sentinel_upstream_healthy"} {
		if !used[must] {
			t.Errorf("dashboard never queries %s", must)
		}
	}
	if t.Failed() {
		names := make([]string, 0, len(exposed))
		for n := range exposed {
			if strings.HasPrefix(n, "sentinel_") {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		t.Logf("exposed sentinel metrics: %v", names)
	}
}

func grep(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
