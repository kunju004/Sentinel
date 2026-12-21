package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kunju004/Sentinel/internal/config"
	"github.com/kunju004/Sentinel/internal/metrics"
	"github.com/kunju004/Sentinel/internal/upstream"
)

// syncBuf is a goroutine-safe log sink: the access log line is written after
// the client already has its response, so tests must read it under a lock.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// logLine waits for a JSON log line matching pred and returns it.
func (s *syncBuf) logLine(t *testing.T, pred func(map[string]any) bool) map[string]any {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, ln := range strings.Split(s.String(), "\n") {
			var m map[string]any
			if json.Unmarshal([]byte(ln), &m) == nil && pred(m) {
				return m
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no matching log line; logs:\n%s", s.String())
	return nil
}

type stack struct {
	url      string
	logs     *syncBuf
	upHits   atomic.Int64
	lastBody atomic.Value // []byte
	lastID   atomic.Value // string
	metrics  *metrics.Metrics
}

// newStack runs a gateway over one upstream that records what it receives.
func newStack(t *testing.T, routesYAML string) *stack {
	t.Helper()
	st := &stack{logs: &syncBuf{}}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.upHits.Add(1)
		b, _ := io.ReadAll(r.Body)
		st.lastBody.Store(b)
		st.lastID.Store(r.Header.Get("X-Request-ID"))
		if r.URL.Path == "/stream" {
			w.Header().Set("Content-Type", "text/event-stream")
			for i := range 3 {
				fmt.Fprintf(w, "data: %d\n\n", i)
				w.(http.Flusher).Flush()
				time.Sleep(20 * time.Millisecond)
			}
			return
		}
		fmt.Fprintf(w, "ok %d", len(b))
	}))
	t.Cleanup(up.Close)

	cfg, err := config.Parse([]byte(fmt.Sprintf("upstreams: [{name: u, targets: [{url: %q}]}]\nroutes:\n%s", up.URL, routesYAML)))
	if err != nil {
		t.Fatal(err)
	}
	pools, err := upstream.BuildPools(cfg)
	if err != nil {
		t.Fatal(err)
	}
	st.metrics = metrics.New(pools)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	log := slog.New(slog.NewJSONHandler(st.logs, nil))
	h, err := BuildHandler(ctx, cfg, pools, log, st.metrics)
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(h)
	t.Cleanup(gw.Close)
	st.url = gw.URL
	return st
}

func (st *stack) do(t *testing.T, method, path string, hdr map[string]string, body string) (*http.Response, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, st.url+path, rd)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

const shieldRoutes = `
  - {name: shield, upstream: u, match: {path_prefix: "/shield/"}, inspect: {sql_injection: true, path_traversal: true}}
  - {name: watch,  upstream: u, match: {path_prefix: "/watch/"},  inspect: {sql_injection: true, path_traversal: true, mode: log_only}}
  - {name: open,   upstream: u, match: {path_prefix: "/"}}
`

// The table an interviewer will ask about: what is blocked, what is not, and
// at which layer of the request it was found.
func TestInspection_EndToEnd(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	const js = "application/json"
	tests := []struct {
		name, method, path string
		hdr                map[string]string
		body               string
		want               int
	}{
		// ---------- blocked: query string
		{"sqli in query", "GET", "/shield/s?id=1+UNION+SELECT+null,null", nil, "", 403},
		{"sqli tautology in query", "GET", "/shield/s?user=x%27%20or%20%271%27=%271", nil, "", 403},
		{"sqli double-encoded in query", "GET", "/shield/s?id=1%2520or%25201%253D1", nil, "", 403},
		{"sqli in query key", "GET", "/shield/s?1+or+1%3D1=x", nil, "", 403},
		{"sqli hidden behind raw semicolon", "GET", "/shield/s?a=1;b=1%27%3B%20DROP%20TABLE%20users", nil, "", 403},
		{"traversal in query", "GET", "/shield/dl?file=../../etc/passwd", nil, "", 403},
		{"traversal encoded in query", "GET", "/shield/dl?file=%2e%2e%2f%2e%2e%2fsecret", nil, "", 403},
		{"sensitive file in query", "GET", "/shield/dl?file=/etc/passwd", nil, "", 403},
		// ---------- blocked: path
		{"traversal in path", "GET", "/shield/a/../../admin", nil, "", 403},
		{"traversal encoded in path", "GET", "/shield/a/%2e%2e/%2e%2e/admin", nil, "", 403},
		{"null byte in path", "GET", "/shield/a%00.png", nil, "", 403},
		// ---------- blocked: body
		{"sqli in form body", "POST", "/shield/login", map[string]string{"Content-Type": form}, "user=admin%27--&pw=x", 403},
		{"sqli in json body", "POST", "/shield/login", map[string]string{"Content-Type": js}, `{"user":"x' or '1'='1","pw":"y"}`, 403},
		{"sqli in json via unicode escape", "POST", "/shield/login", map[string]string{"Content-Type": js}, `{"user":"x\u0027 or \u00271\u0027=\u00271"}`, 403},
		{"sqli in nested json array", "POST", "/shield/q", map[string]string{"Content-Type": js}, `{"a":[{"b":["1 union select null,null"]}]}`, 403},
		{"sqli in json key", "POST", "/shield/q", map[string]string{"Content-Type": js}, `{"1 or 1=1":"x"}`, 403},
		{"sqli in unparseable json falls back to raw", "POST", "/shield/q", map[string]string{"Content-Type": js}, `{"a": 1 union select null,null`, 403},
		{"sqli in text body", "POST", "/shield/q", map[string]string{"Content-Type": "text/plain"}, "1; DROP TABLE users", 403},
		{"traversal in json body", "POST", "/shield/q", map[string]string{"Content-Type": js}, `{"file":"../../x"}`, 403},
		// ---------- blocked: headers
		{"sqli in cookie", "GET", "/shield/s", map[string]string{"Cookie": "session=1' or '1'='1"}, "", 403},
		{"sqli in referer", "GET", "/shield/s", map[string]string{"Referer": "http://x/?a=1 union select null,null"}, "", 403},

		// ---------- allowed: ordinary traffic a naive filter would block
		{"O'Brien in query", "GET", "/shield/s?name=O%27Brien", nil, "", 200},
		{"prose with select/union", "GET", "/shield/s?q=please+select+an+option+from+the+labor+union+list", nil, "", 200},
		{"search with and/or", "GET", "/shield/s?q=salt+and+pepper+or+garlic", nil, "", 200},
		{"version-like path", "GET", "/shield/files/v1..2/report", nil, "", 200},
		{"ellipsis in query", "GET", "/shield/s?q=wait...", nil, "", 200},
		{"url as value", "GET", "/shield/s?next=https%3A%2F%2Fexample.com%2Fa%2Fb", nil, "", 200},
		{"json with apostrophes", "POST", "/shield/c", map[string]string{"Content-Type": js}, `{"comment":"it's the user's best-seller -- really"}`, 200},
		{"form with prose", "POST", "/shield/c", map[string]string{"Content-Type": form}, "bio=I+select+only+the+best+union+made+goods", 200},
		{"real browser UA", "GET", "/shield/s", map[string]string{"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"}, "", 200},
		{"normal cookie", "GET", "/shield/s", map[string]string{"Cookie": "session=abc123; theme=dark; lang=en-US"}, "", 200},
		{"text body mentioning /etc/passwd (non-strict)", "POST", "/shield/c", map[string]string{"Content-Type": "text/plain"}, "tutorial: cat /etc/passwd lists users", 200},

		// ---------- documented non-coverage (asserted, so the README claim is tested)
		{"binary body not inspected", "POST", "/shield/up", map[string]string{"Content-Type": "application/octet-stream"}, "1 union select null,null", 200},
		{"multipart not inspected", "POST", "/shield/up", map[string]string{"Content-Type": "multipart/form-data; boundary=x"}, "--x\r\n\r\n1 union select null,null\r\n--x--", 200},
		{"route without inspection", "GET", "/open?id=1+UNION+SELECT+null,null", nil, "", 200},
	}
	st := newStack(t, shieldRoutes)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := st.upHits.Load()
			resp, body := st.do(t, tc.method, tc.path, tc.hdr, tc.body)
			if resp.StatusCode != tc.want {
				t.Fatalf("status %d want %d (%s)", resp.StatusCode, tc.want, body)
			}
			reached := st.upHits.Load() - before
			if tc.want == 403 {
				if reached != 0 {
					t.Fatal("blocked request reached the upstream")
				}
				if strings.Contains(body, "union") || strings.Contains(body, "select") {
					t.Fatalf("block response must not echo the payload: %s", body)
				}
			} else if reached != 1 {
				t.Fatalf("allowed request reached upstream %d times", reached)
			}
		})
	}
}

func TestInspection_LogOnlyPassesButLogs(t *testing.T) {
	st := newStack(t, shieldRoutes)
	resp, _ := st.do(t, "GET", "/watch/s?id=1+UNION+SELECT+null,null", nil, "")
	if resp.StatusCode != 200 {
		t.Fatalf("log_only must not block, got %d", resp.StatusCode)
	}
	m := st.logs.logLine(t, func(m map[string]any) bool { return m["rule"] == "union_select" })
	if m["route"] != "watch" || m["where"] != "query" || !strings.Contains(fmt.Sprint(m["msg"]), "log_only") {
		t.Fatalf("log line: %v", m)
	}
}

func TestInspection_BodyReplayedIntactToUpstream(t *testing.T) {
	st := newStack(t, shieldRoutes)
	want := `{"items":[{"sku":"A-1","qty":2},{"sku":"B-2","qty":1}],"note":"café ☕"}`
	resp, _ := st.do(t, "POST", "/shield/order", map[string]string{"Content-Type": "application/json"}, want)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := string(st.lastBody.Load().([]byte)); got != want {
		t.Fatalf("upstream body altered by inspection:\n got %q\nwant %q", got, want)
	}
}

func TestInspection_OversizedBody(t *testing.T) {
	st := newStack(t, shieldRoutes)
	big := `{"pad":"` + strings.Repeat("a", 200<<10) + `"}`
	hdr := map[string]string{"Content-Type": "application/json"}

	// block mode: refuse rather than inspect only a prefix (padding bypass).
	if resp, _ := st.do(t, "POST", "/shield/q", hdr, big); resp.StatusCode != 413 {
		t.Fatalf("block mode: status %d want 413", resp.StatusCode)
	}
	// ...and prove the padding trick is closed: payload placed after the limit.
	evil := `{"pad":"` + strings.Repeat("a", 100<<10) + `","q":"1 union select null,null"}`
	if resp, _ := st.do(t, "POST", "/shield/q", hdr, evil); resp.StatusCode == 200 {
		t.Fatal("payload hidden behind padding got through")
	}
	// log_only: passes, and the upstream receives every byte.
	before := st.upHits.Load()
	if resp, _ := st.do(t, "POST", "/watch/q", hdr, big); resp.StatusCode != 200 {
		t.Fatalf("log_only oversized: status %d", resp.StatusCode)
	}
	if st.upHits.Load() != before+1 || len(st.lastBody.Load().([]byte)) != len(big) {
		t.Fatalf("upstream got %d of %d bytes", len(st.lastBody.Load().([]byte)), len(big))
	}
}

func TestRateLimit_EndToEnd(t *testing.T) {
	st := newStack(t, `
  - {name: ip,  upstream: u, match: {path_prefix: "/ip/"},  rate_limit: {rate: 1, burst: 3}}
  - {name: key, upstream: u, match: {path_prefix: "/key/"}, rate_limit: {rate: 1, burst: 2, key: "header:X-Api-Key"}}
  - {name: free, upstream: u, match: {path_prefix: "/"}}
`)
	codes := func(path string, hdr map[string]string, n int) []int {
		var out []int
		for range n {
			r, _ := st.do(t, "GET", path, hdr, "")
			out = append(out, r.StatusCode)
		}
		return out
	}
	if got := fmt.Sprint(codes("/ip/x", nil, 5)); got != "[200 200 200 429 429]" {
		t.Fatalf("per-ip burst: %s", got)
	}
	resp, body := st.do(t, "GET", "/ip/x", nil, "")
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" || !strings.Contains(body, "rate limit") {
		t.Fatalf("429 response malformed: %d %v %s", resp.StatusCode, resp.Header, body)
	}
	// Different API keys are separate clients on the same route...
	a := fmt.Sprint(codes("/key/x", map[string]string{"X-Api-Key": "alice"}, 3))
	b := fmt.Sprint(codes("/key/x", map[string]string{"X-Api-Key": "bob"}, 3))
	if a != "[200 200 429]" || b != "[200 200 429]" {
		t.Fatalf("per-key isolation broken: alice=%s bob=%s", a, b)
	}
	// ...a missing header falls back to the IP bucket, so it cannot bypass.
	if got := fmt.Sprint(codes("/key/x", nil, 3)); got != "[200 200 429]" {
		t.Fatalf("missing header: %s", got)
	}
	// Limits are per-route: exhausting /ip/ does not affect /free.
	if got := codes("/free", nil, 10); fmt.Sprint(got) != "[200 200 200 200 200 200 200 200 200 200]" {
		t.Fatalf("unlimited route throttled: %v", got)
	}
	// Rate-limited responses are tagged for logs/metrics.
	m := st.logs.logLine(t, func(m map[string]any) bool { return m["blocked_by"] == "rate_limit" })
	if m["status"].(float64) != 429 || m["route"] != "ip" {
		t.Fatalf("access log: %v", m)
	}
}

func TestRateLimit_BlocksBeforeInspectionBuffersBody(t *testing.T) {
	st := newStack(t, `
  - {name: r, upstream: u, rate_limit: {rate: 1, burst: 1}, inspect: {sql_injection: true}}
`)
	hdr := map[string]string{"Content-Type": "application/json"}
	st.do(t, "POST", "/x", hdr, `{"a":1}`) // consumes the single token
	resp, _ := st.do(t, "POST", "/x", hdr, `{"a":"1 union select null,null"}`)
	m := st.logs.logLine(t, func(m map[string]any) bool { return m["blocked_by"] != nil })
	if resp.StatusCode != 429 || m["blocked_by"] != "rate_limit" {
		t.Fatalf("flood must be shed by the limiter first: status=%d blocked_by=%v", resp.StatusCode, m["blocked_by"])
	}
}

func TestCorrelationID_EndToEnd(t *testing.T) {
	st := newStack(t, `  - {name: r, upstream: u, inspect: {sql_injection: true}}`)

	// Generated when absent: same ID on the response, at the upstream, and in logs.
	resp, _ := st.do(t, "GET", "/a", nil, "")
	id := resp.Header.Get("X-Request-ID")
	if len(id) != 32 || st.lastID.Load().(string) != id {
		t.Fatalf("response ID %q, upstream saw %q", id, st.lastID.Load())
	}
	st.logs.logLine(t, func(m map[string]any) bool { return m["request_id"] == id && m["msg"] == "request" })

	// A well-formed client ID is preserved end to end.
	resp, _ = st.do(t, "GET", "/a", map[string]string{"X-Request-ID": "client-trace-7"}, "")
	if resp.Header.Get("X-Request-ID") != "client-trace-7" || st.lastID.Load().(string) != "client-trace-7" {
		t.Fatalf("client ID not preserved: %q / %q", resp.Header.Get("X-Request-ID"), st.lastID.Load())
	}

	// Blocked responses carry the ID in body and header, and the block log line shares it.
	resp, body := st.do(t, "GET", "/a?id=1+or+1=1", map[string]string{"X-Request-ID": "blocked-1"}, "")
	var jb map[string]string
	if json.Unmarshal([]byte(body), &jb) != nil || jb["request_id"] != "blocked-1" || resp.StatusCode != 403 {
		t.Fatalf("blocked body %q status %d", body, resp.StatusCode)
	}
	blk := st.logs.logLine(t, func(m map[string]any) bool { return m["request_id"] == "blocked-1" && m["rule"] == "tautology" })
	acc := st.logs.logLine(t, func(m map[string]any) bool { return m["request_id"] == "blocked-1" && m["msg"] == "request" })
	if blk["kind"] != "sqli" || blk["where"] != "query" || acc["blocked_by"] != "sqli:tautology" || acc["status"].(float64) != 403 {
		t.Fatalf("block log %v / access log %v", blk, acc)
	}
}

func TestAccessLog_Fields(t *testing.T) {
	st := newStack(t, `  - {name: api, upstream: u, match: {path_prefix: "/api/"}}`)
	st.do(t, "GET", "/api/users?token=SECRET", map[string]string{"User-Agent": "test-agent/1.0", "X-Request-ID": "fields-1"}, "")
	st.do(t, "GET", "/nowhere", map[string]string{"X-Request-ID": "fields-2"}, "")

	m := st.logs.logLine(t, func(m map[string]any) bool { return m["request_id"] == "fields-1" && m["msg"] == "request" })
	want := map[string]any{"method": "GET", "path": "/api/users", "status": 200.0, "route": "api", "user_agent": "test-agent/1.0", "remote_ip": "127.0.0.1"}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %v, want %v", k, m[k], v)
		}
	}
	if m["bytes"].(float64) <= 0 || m["duration_ms"] == nil {
		t.Errorf("bytes/duration missing: %v", m)
	}
	if strings.Contains(st.logs.String(), "SECRET") {
		t.Error("query string (token) leaked into logs")
	}
	nf := st.logs.logLine(t, func(m map[string]any) bool { return m["request_id"] == "fields-2" && m["msg"] == "request" })
	if nf["status"].(float64) != 404 || nf["route"] != "" {
		t.Errorf("no-route log: %v", nf)
	}
}

func TestStreamingSurvivesFullStack(t *testing.T) {
	st := newStack(t, `  - {name: r, upstream: u, rate_limit: {rate: 100, burst: 100}, inspect: {sql_injection: true}}`)
	resp, err := http.Get(st.url + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	start := time.Now()
	buf := make([]byte, 32)
	n, _ := resp.Body.Read(buf)
	if !strings.HasPrefix(string(buf[:n]), "data: 0") || time.Since(start) > 45*time.Millisecond {
		t.Fatalf("first SSE chunk %q after %v: a middleware is buffering or hiding Flusher", buf[:n], time.Since(start))
	}
}

func TestFullStack_ConcurrentRace(t *testing.T) {
	st := newStack(t, `
  - {name: r, upstream: u, rate_limit: {rate: 100000, burst: 100000}, inspect: {sql_injection: true, path_traversal: true}}`)
	var wg sync.WaitGroup
	var bad atomic.Int64
	for g := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 60 {
				path, want := "/ok?i="+fmt.Sprint(i), 200
				if i%5 == 0 {
					path, want = "/x?q=1+union+select+null,null", 403
				}
				body := ""
				if g%2 == 0 {
					body = fmt.Sprintf(`{"n":%d}`, i)
				}
				resp, err := http.Post(st.url+path, "application/json", strings.NewReader(body))
				if err != nil || resp.StatusCode != want {
					bad.Add(1)
				}
				if resp != nil {
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d unexpected responses under concurrency", bad.Load())
	}
}

func TestMetrics_EndToEnd(t *testing.T) {
	st := newStack(t, `
  - {name: api, upstream: u, match: {path_prefix: "/api/"}, rate_limit: {rate: 1, burst: 2}, inspect: {sql_injection: true}}
`)
	for range 4 { // 2 allowed, 2 rate limited
		st.do(t, "GET", "/api/x", nil, "")
	}
	st.do(t, "GET", "/nowhere", nil, "")
	// A fresh client IP is not possible on loopback, so use the header key route instead.
	scrape := func() string {
		rec := httptest.NewRecorder()
		st.metrics.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		return rec.Body.String()
	}
	deadline := time.Now().Add(2 * time.Second)
	var out string
	for time.Now().Before(deadline) {
		out = scrape()
		// End() runs after the response is written, so poll briefly.
		if strings.Contains(out, `sentinel_requests_total{code="404",method="GET",route="none"} 1`) &&
			strings.Contains(out, `sentinel_requests_total{code="429",method="GET",route="api"} 2`) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, w := range []string{
		`sentinel_requests_total{code="200",method="GET",route="api"} 2`,
		`sentinel_requests_total{code="429",method="GET",route="api"} 2`,
		`sentinel_requests_total{code="404",method="GET",route="none"} 1`,
		`sentinel_blocked_total{reason="rate_limit",route="api",rule="none"} 2`,
		`sentinel_request_duration_seconds_count{route="api"} 4`,
		`sentinel_upstream_healthy{target="`,
	} {
		if !strings.Contains(out, w) {
			t.Errorf("scrape missing %q", w)
		}
	}
}
