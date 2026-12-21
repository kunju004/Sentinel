package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kunju004/Sentinel/internal/config"
	"github.com/kunju004/Sentinel/internal/upstream"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// gateway builds a real Handler from YAML and serves it on a test listener.
func gateway(t *testing.T, yaml string) (*httptest.Server, map[string]*upstream.Pool) {
	t.Helper()
	cfg, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	pools, err := upstream.BuildPools(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(cfg, pools, quiet, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, pools
}

// echo replies with what the upstream observed, as JSON.
type seen struct {
	Path, RawQuery, Host, XFF, XFProto, XFHost, Forwarded string
	Name                                                  string
}

func echoServer(t *testing.T, name string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(seen{
			Path: r.URL.Path, RawQuery: r.URL.RawQuery, Host: r.Host,
			XFF: r.Header.Get("X-Forwarded-For"), XFProto: r.Header.Get("X-Forwarded-Proto"),
			XFHost: r.Header.Get("X-Forwarded-Host"), Forwarded: r.Header.Get("Forwarded"), Name: name,
		})
	}))
	t.Cleanup(s.Close)
	return s
}

func do(t *testing.T, method, url, host string, hdr map[string]string, body io.Reader) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func decode(t *testing.T, b []byte) seen {
	t.Helper()
	var s seen
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatalf("bad upstream body %q: %v", b, err)
	}
	return s
}

func TestRouting_HostAndPath(t *testing.T) {
	a, b, c := echoServer(t, "a"), echoServer(t, "b"), echoServer(t, "c")
	gw, _ := gateway(t, fmt.Sprintf(`
upstreams:
  - {name: a, targets: [{url: %q}]}
  - {name: b, targets: [{url: %q}]}
  - {name: c, targets: [{url: %q}]}
routes:
  - {name: a, upstream: a, match: {path_prefix: "/api/"}}
  - {name: b, upstream: b, match: {host: "shop.example.com", path_prefix: "/"}}
  - {name: c, upstream: c, match: {host: "*.example.com", path_prefix: "/static/"}}
`, a.URL, b.URL, c.URL))

	tests := []struct {
		name, host, path string
		wantStatus       int
		wantUpstream     string
	}{
		{"path route", "", "/api/users", 200, "a"},
		{"host route", "shop.example.com", "/anything", 200, "b"},
		{"host+port still matches", "shop.example.com:8443", "/anything", 200, "b"},
		{"wildcard host + prefix", "cdn.example.com", "/static/x.css", 200, "c"},
		{"wildcard host, wrong prefix", "cdn.example.com", "/other", 404, ""},
		{"no route", "", "/nothing", 404, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := do(t, "GET", gw.URL+tc.path, tc.host, nil, nil)
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status %d, want %d (%s)", resp.StatusCode, tc.wantStatus, body)
			}
			if tc.wantUpstream != "" {
				if got := decode(t, body).Name; got != tc.wantUpstream {
					t.Fatalf("served by %q, want %q", got, tc.wantUpstream)
				}
			} else if !strings.Contains(string(body), `"error"`) {
				t.Fatalf("404 body should be JSON error, got %q", body)
			}
		})
	}
}

func TestStripPrefix_AndQueryPreserved(t *testing.T) {
	up := echoServer(t, "u")
	gw, _ := gateway(t, fmt.Sprintf(`
upstreams: [{name: u, targets: [{url: %q}]}]
routes: [{name: r, upstream: u, match: {path_prefix: "/v1/"}, strip_prefix: "/v1"}]`, up.URL))

	tests := []struct{ name, in, wantPath, wantQuery string }{
		{"simple", "/v1/users", "/users", ""},
		{"query kept", "/v1/users?a=1&b=two", "/users", "a=1&b=two"},
		{"exact prefix root", "/v1/", "/", ""},
		{"encoded slash decoded in Path", "/v1/files/a%2Fb", "/files/a/b", ""}, // upstream Path is the decoded view
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, body := do(t, "GET", gw.URL+tc.in, "", nil, nil)
			s := decode(t, body)
			if s.Path != tc.wantPath || s.RawQuery != tc.wantQuery {
				t.Fatalf("upstream saw path=%q query=%q; want %q %q", s.Path, s.RawQuery, tc.wantPath, tc.wantQuery)
			}
		})
	}
}

func TestStripPrefixUnit(t *testing.T) {
	tests := []struct {
		name, path, raw, prefix, wantPath, wantRaw string
	}{
		{"basic", "/v1/a", "", "/v1", "/a", ""},
		{"becomes root", "/v1", "", "/v1", "/", ""},
		{"no match untouched", "/v2/a", "", "/v1", "/v2/a", ""},
		{"rawpath trimmed too", "/v1/a/b", "/v1/a%2Fb", "/v1", "/a/b", "/a%2Fb"},
		{"rawpath cleared if prefix absent", "/v1/a", "/%76%31/a", "/v1", "/a", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u := &url.URL{Path: tc.path, RawPath: tc.raw}
			stripPrefix(u, tc.prefix)
			if u.Path != tc.wantPath || u.RawPath != tc.wantRaw {
				t.Fatalf("got %q/%q want %q/%q", u.Path, u.RawPath, tc.wantPath, tc.wantRaw)
			}
		})
	}
}

func TestForwardedHeaders_NotSpoofable(t *testing.T) {
	up := echoServer(t, "u")
	gw, _ := gateway(t, fmt.Sprintf(`
upstreams: [{name: u, targets: [{url: %q}]}]
routes: [{name: r, upstream: u}]`, up.URL))

	_, body := do(t, "GET", gw.URL+"/", "app.example.com", map[string]string{
		"X-Forwarded-For":   "6.6.6.6",
		"X-Forwarded-Host":  "evil.example",
		"X-Forwarded-Proto": "https",
		"Forwarded":         "for=6.6.6.6",
	}, nil)
	s := decode(t, body)
	if s.XFF != "127.0.0.1" {
		t.Errorf("X-Forwarded-For = %q: client-supplied value must be replaced, not appended", s.XFF)
	}
	if s.XFHost != "app.example.com" || s.XFProto != "http" || s.Forwarded != "" {
		t.Errorf("forwarded headers not rewritten: host=%q proto=%q fwd=%q", s.XFHost, s.XFProto, s.Forwarded)
	}
	// Host sent upstream is the upstream's own, not the client's.
	if strings.Contains(s.Host, "app.example.com") {
		t.Errorf("upstream saw client Host %q", s.Host)
	}
}

func TestHopByHopHeadersStripped(t *testing.T) {
	var got http.Header
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }))
	defer up.Close()
	gw, _ := gateway(t, fmt.Sprintf(`
upstreams: [{name: u, targets: [{url: %q}]}]
routes: [{name: r, upstream: u}]`, up.URL))
	do(t, "GET", gw.URL, "", map[string]string{"Connection": "X-Secret", "X-Secret": "1", "Keep-Alive": "timeout=5", "X-Keep": "yes"}, nil)
	if got.Get("X-Secret") != "" || got.Get("Keep-Alive") != "" {
		t.Errorf("hop-by-hop headers leaked upstream: %v", got)
	}
	if got.Get("X-Keep") != "yes" {
		t.Errorf("end-to-end header dropped: %v", got)
	}
}

func TestErrorStatuses(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := "http://" + l.Addr().String()
	l.Close()

	gw, pools := gateway(t, fmt.Sprintf(`
limits: {max_body_bytes: 16}
upstreams:
  - {name: dead, targets: [{url: %q}]}
  - {name: slow, request_timeout: 100ms, targets: [{url: %q}]}
  - {name: down, targets: [{url: %q}]}
routes:
  - {name: dead, upstream: dead, match: {path_prefix: "/dead"}}
  - {name: slow, upstream: slow, match: {path_prefix: "/slow"}}
  - {name: down, upstream: down, match: {path_prefix: "/down"}}
`, dead, slow.URL, slow.URL))
	pools["down"].Targets[0].SetHealthyForTest(false)

	tests := []struct {
		name, method, path, body string
		want                     int
	}{
		{"connection refused -> 502", "GET", "/dead", "", 502},
		{"response header timeout -> 504", "GET", "/slow", "", 504},
		{"all targets unhealthy -> 503", "GET", "/down", "", 503},
		{"body over limit -> 413", "POST", "/slow", strings.Repeat("x", 64), 413},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, b := do(t, tc.method, gw.URL+tc.path, "", nil, strings.NewReader(tc.body))
			if resp.StatusCode != tc.want {
				t.Fatalf("status %d want %d body=%s", resp.StatusCode, tc.want, b)
			}
			if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
				t.Fatalf("content-type %q", ct)
			}
		})
	}
}

func TestStatusFor(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"no healthy", upstream.ErrNoHealthyUpstream, 503},
		{"wrapped no healthy", fmt.Errorf("x: %w", upstream.ErrNoHealthyUpstream), 503},
		{"canceled", context.Canceled, 499},
		{"deadline", context.DeadlineExceeded, 504},
		{"net timeout", &net.DNSError{IsTimeout: true}, 504},
		{"max bytes", &http.MaxBytesError{Limit: 1}, 413},
		{"other", errors.New("boom"), 502},
	}
	for _, tc := range tests {
		if got, _ := StatusFor(tc.err); got != tc.want {
			t.Errorf("%s: got %d want %d", tc.name, got, tc.want)
		}
	}
}

func TestFailoverEndToEnd(t *testing.T) {
	live := echoServer(t, "live")
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := "http://" + l.Addr().String()
	l.Close()
	gw, _ := gateway(t, fmt.Sprintf(`
upstreams: [{name: u, retries: 1, targets: [{url: %q}, {url: %q}]}]
routes: [{name: r, upstream: u}]`, dead, live.URL))
	for i := range 10 {
		resp, _ := do(t, "GET", gw.URL, "", nil, nil)
		if resp.StatusCode != 200 {
			t.Fatalf("request %d: status %d; failover should mask the dead target", i, resp.StatusCode)
		}
	}
}

func TestStreamingResponse(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for i := range 3 {
			fmt.Fprintf(w, "data: %d\n\n", i)
			w.(http.Flusher).Flush()
			time.Sleep(20 * time.Millisecond)
		}
	}))
	defer up.Close()
	gw, _ := gateway(t, fmt.Sprintf(`
upstreams: [{name: u, targets: [{url: %q}]}]
routes: [{name: r, upstream: u}]`, up.URL))
	resp, err := http.Get(gw.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// First event must arrive before the stream ends (i.e. proxy flushes).
	buf := make([]byte, 64)
	start := time.Now()
	n, _ := resp.Body.Read(buf)
	if !strings.HasPrefix(string(buf[:n]), "data: 0") || time.Since(start) > 40*time.Millisecond {
		t.Fatalf("first SSE chunk %q after %v: proxy is buffering", buf[:n], time.Since(start))
	}
	rest, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(rest), "data: 2") {
		t.Fatalf("stream truncated: %q", rest)
	}
}

func TestConcurrentLoadBalancing(t *testing.T) {
	var hits [3]atomic.Int64
	var ups [3]string
	for i := range ups {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits[i].Add(1)
			w.Write([]byte("ok"))
		}))
		defer s.Close()
		ups[i] = s.URL
	}
	gw, _ := gateway(t, fmt.Sprintf(`
upstreams: [{name: u, targets: [{url: %q}, {url: %q}, {url: %q}]}]
routes: [{name: r, upstream: u}]`, ups[0], ups[1], ups[2]))

	const workers, per = 16, 100
	var wg sync.WaitGroup
	var bad atomic.Int64
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: workers}}
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range per {
				resp, err := client.Get(gw.URL)
				if err != nil {
					bad.Add(1)
					continue
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 200 {
					bad.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d failed requests", bad.Load())
	}
	total := int64(workers * per)
	for i := range hits {
		if got := hits[i].Load(); got < total/3-5 || got > total/3+5 {
			t.Errorf("upstream %d got %d of %d: round-robin should be near-uniform", i, got, total)
		}
	}
}
