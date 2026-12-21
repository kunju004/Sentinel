// Package config defines Sentinel's configuration model: the YAML schema,
// default values and validation. Everything the gateway needs at runtime is
// derived from a single immutable *Config built here.
package config

import "time"

// Load-balancing strategies.
const (
	StrategyRoundRobin = "round_robin"
	StrategyLeastConn  = "least_conn"
)

// Inspection modes.
const (
	ModeBlock   = "block"
	ModeLogOnly = "log_only"
)

// Config is the root of the configuration file.
type Config struct {
	Listen      string     `yaml:"listen"`       // data-plane address
	AdminListen string     `yaml:"admin_listen"` // /healthz, /readyz, /metrics
	TLS         *TLS       `yaml:"tls"`          // nil => plain HTTP
	Log         Log        `yaml:"log"`
	Limits      Limits     `yaml:"limits"`
	Upstreams   []Upstream `yaml:"upstreams"`
	Routes      []Route    `yaml:"routes"`
}

// TLS configures TLS termination on the data-plane listener.
type TLS struct {
	CertFile   string `yaml:"cert_file"`
	KeyFile    string `yaml:"key_file"`
	MinVersion string `yaml:"min_version"` // "1.2" (default) or "1.3"
}

// Log configures structured logging. Output is always JSON on stdout.
type Log struct {
	Level string `yaml:"level"` // debug|info|warn|error
}

// Limits are server-wide safety limits.
type Limits struct {
	MaxBodyBytes      int64         `yaml:"max_body_bytes"`
	ReadHeaderTimeout time.Duration `yaml:"read_header_timeout"`
	IdleTimeout       time.Duration `yaml:"idle_timeout"`
}

// Upstream is a pool of interchangeable targets.
type Upstream struct {
	Name           string        `yaml:"name"`
	Strategy       string        `yaml:"strategy"`
	Targets        []Target      `yaml:"targets"`
	HealthCheck    *HealthCheck  `yaml:"health_check"` // nil => no active checks
	Retries        int           `yaml:"retries"`      // extra attempts on connect failure
	RequestTimeout time.Duration `yaml:"request_timeout"`
	TLS            *UpstreamTLS  `yaml:"tls"` // nil => default system trust, no client cert
}

// Target is one backend instance.
type Target struct {
	URL string `yaml:"url"`
}

// HealthCheck configures active HTTP probing of every target in a pool.
type HealthCheck struct {
	Path               string        `yaml:"path"`
	Interval           time.Duration `yaml:"interval"`
	Timeout            time.Duration `yaml:"timeout"`
	UnhealthyThreshold int           `yaml:"unhealthy_threshold"` // consecutive failures to mark down
	HealthyThreshold   int           `yaml:"healthy_threshold"`   // consecutive successes to mark up
}

// UpstreamTLS configures (m)TLS for connections to an upstream.
type UpstreamTLS struct {
	CAFile     string `yaml:"ca_file"`   // trust anchor for the upstream's server cert
	CertFile   string `yaml:"cert_file"` // client cert presented to the upstream (mTLS)
	KeyFile    string `yaml:"key_file"`
	ServerName string `yaml:"server_name"` // SNI / verification name override
}

// Route maps matching requests to an upstream pool.
type Route struct {
	Name        string     `yaml:"name"`
	Match       Match      `yaml:"match"`
	Upstream    string     `yaml:"upstream"`
	StripPrefix string     `yaml:"strip_prefix"`
	RateLimit   *RateLimit `yaml:"rate_limit"` // nil => unlimited
	Inspect     *Inspect   `yaml:"inspect"`    // nil => no inspection
}

// Match selects requests by host and/or path prefix.
type Match struct {
	Host       string `yaml:"host"`        // optional; exact or "*.example.com"
	PathPrefix string `yaml:"path_prefix"` // default "/"
}

// RateLimit is a per-client token bucket scoped to one route.
type RateLimit struct {
	Rate  float64 `yaml:"rate"`  // tokens (requests) per second
	Burst int     `yaml:"burst"` // bucket capacity
	Key   string  `yaml:"key"`   // "ip" (default) or "header:<Name>"
}

// Inspect enables request inspection filters for a route.
type Inspect struct {
	SQLInjection  bool   `yaml:"sql_injection"`
	PathTraversal bool   `yaml:"path_traversal"`
	Mode          string `yaml:"mode"` // block (default) | log_only
}
