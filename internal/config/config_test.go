package config

import (
	"strings"
	"testing"
	"time"
)

const minimal = `
upstreams:
  - name: api
    targets: [{url: "http://127.0.0.1:9001"}]
routes:
  - name: root
    upstream: api
`

func TestParse_DefaultsApplied(t *testing.T) {
	c, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		name string
		got  any
		want any
	}{
		{"listen", c.Listen, ":8080"},
		{"admin", c.AdminListen, ":9090"},
		{"log level", c.Log.Level, "info"},
		{"max body", c.Limits.MaxBodyBytes, int64(10 << 20)},
		{"strategy", c.Upstreams[0].Strategy, StrategyRoundRobin},
		{"request timeout", c.Upstreams[0].RequestTimeout, 30 * time.Second},
		{"path prefix", c.Routes[0].Match.PathPrefix, "/"},
	}
	for _, tc := range checks {
		if tc.got != tc.want {
			t.Errorf("%s = %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}

func TestParse_FullDocument(t *testing.T) {
	doc := `
listen: ":8443"
tls: {cert_file: c.pem, key_file: k.pem}
upstreams:
  - name: api
    strategy: least_conn
    retries: 1
    targets: [{url: "http://a:1"}, {url: "https://b:2"}]
    health_check: {interval: 2s, timeout: 500ms}
    tls: {ca_file: ca.pem, cert_file: c.pem, key_file: k.pem, server_name: api.internal}
routes:
  - name: api
    match: {host: "API.Example.COM.", path_prefix: "/v1/"}
    upstream: api
    strip_prefix: /v1
    rate_limit: {rate: 10, burst: 20}
    inspect: {sql_injection: true, path_traversal: true}
`
	c, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	r := c.Routes[0]
	if r.Match.Host != "api.example.com" {
		t.Errorf("host not normalized: %q", r.Match.Host)
	}
	if r.RateLimit.Key != "ip" || r.Inspect.Mode != ModeBlock {
		t.Errorf("route defaults: key=%q mode=%q", r.RateLimit.Key, r.Inspect.Mode)
	}
	hc := c.Upstreams[0].HealthCheck
	if hc.Path != "/healthz" || hc.UnhealthyThreshold != 2 || hc.Timeout != 500*time.Millisecond {
		t.Errorf("health check: %+v", hc)
	}
	if c.TLS.MinVersion != "1.2" {
		t.Errorf("tls min version %q", c.TLS.MinVersion)
	}
}

func TestParse_Invalid(t *testing.T) {
	tests := []struct {
		name    string
		doc     string
		wantErr string
	}{
		{"empty", ``, "empty document"},
		{"unknown field", minimal + "\nretires: 3\n", "field retires not found"},
		{"no upstream for route", `
upstreams: [{name: a, targets: [{url: "http://x:1"}]}]
routes: [{name: r, upstream: nope}]`, `no such upstream`},
		{"duplicate upstream", `
upstreams:
  - {name: a, targets: [{url: "http://x:1"}]}
  - {name: a, targets: [{url: "http://y:1"}]}`, "duplicate upstream"},
		{"duplicate route", `
upstreams: [{name: a, targets: [{url: "http://x:1"}]}]
routes: [{name: r, upstream: a}, {name: r, upstream: a}]`, "duplicate route"},
		{"no targets", `upstreams: [{name: a}]`, "at least one target"},
		{"bad scheme", `upstreams: [{name: a, targets: [{url: "ftp://x"}]}]`, "scheme must be http or https"},
		{"target with path", `upstreams: [{name: a, targets: [{url: "http://x/api"}]}]`, "must not contain a path"},
		{"bad strategy", `upstreams: [{name: a, strategy: random, targets: [{url: "http://x:1"}]}]`, "strategy"},
		{"retries >= targets", `upstreams: [{name: a, retries: 1, targets: [{url: "http://x:1"}]}]`, "retries"},
		{"health timeout >= interval", `
upstreams: [{name: a, targets: [{url: "http://x:1"}], health_check: {interval: 1s, timeout: 2s}}]`, "timeout (2s) must be < interval"},
		{"upstream tls cert without key", `
upstreams: [{name: a, targets: [{url: "https://x:1"}], tls: {cert_file: c.pem}}]`, "set together"},
		{"tls missing key", `tls: {cert_file: c.pem}`, "both required"},
		{"tls bad version", `tls: {cert_file: c, key_file: k, min_version: "1.0"}`, "min_version"},
		{"bad log level", `log: {level: loud}`, "log.level"},
		{"rate zero", minimal + "\n    rate_limit: {rate: 0, burst: 1}\n", "rate_limit.rate"},
		{"burst zero", minimal + "\n    rate_limit: {rate: 1, burst: 0}\n", "rate_limit.burst"},
		{"bad limit key", minimal + "\n    rate_limit: {rate: 1, burst: 1, key: cookie}\n", "rate_limit.key"},
		{"empty header key", minimal + "\n    rate_limit: {rate: 1, burst: 1, key: \"header:\"}\n", "rate_limit.key"},
		{"bad inspect mode", minimal + "\n    inspect: {mode: warn}\n", "inspect.mode"},
		{"host with port", minimal + "\n    match: {host: \"a.com:80\"}\n", "bare hostname"},
		{"mid-string wildcard", minimal + "\n    match: {host: \"a.*.com\"}\n", "wildcard"},
		{"prefix without slash", minimal + "\n    match: {path_prefix: api}\n", "must start with /"},
		{"strip prefix without slash", minimal + "\n    strip_prefix: api\n", "must start with /"},
		{"bad route name", `
upstreams: [{name: a, targets: [{url: "http://x:1"}]}]
routes: [{name: "has space", upstream: a}]`, "must match"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.doc))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestValidate_ReportsAllErrors(t *testing.T) {
	_, err := Parse([]byte(`
log: {level: loud}
upstreams: [{name: a, targets: [{url: "ftp://x"}]}]
routes: [{name: r, upstream: missing}]`))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"log.level", "scheme", "no such upstream"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in aggregated error:\n%v", want, err)
		}
	}
}
