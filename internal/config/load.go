package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Load reads, defaults and validates the config file at path.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(b)
}

// Parse decodes YAML, rejects unknown fields (so a typo like "retires:" is an
// error, not silently ignored), applies defaults, then validates.
func Parse(b []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("parse config: empty document")
		}
		return nil, fmt.Errorf("parse config: %w", err)
	}
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// applyDefaults fills zero values. It runs before validation so validation
// only has to reason about the final, fully-populated shape.
func (c *Config) applyDefaults() {
	def := func(s *string, v string) {
		if *s == "" {
			*s = v
		}
	}
	defDur := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	defInt := func(i *int, v int) {
		if *i == 0 {
			*i = v
		}
	}

	def(&c.Listen, ":8080")
	def(&c.AdminListen, ":9090")
	def(&c.Log.Level, "info")
	c.Log.Level = strings.ToLower(c.Log.Level)
	if c.Limits.MaxBodyBytes == 0 {
		c.Limits.MaxBodyBytes = 10 << 20
	}
	defDur(&c.Limits.ReadHeaderTimeout, 5*time.Second)
	defDur(&c.Limits.IdleTimeout, 60*time.Second)
	if c.TLS != nil {
		def(&c.TLS.MinVersion, "1.2")
	}

	for i := range c.Upstreams {
		u := &c.Upstreams[i]
		def(&u.Strategy, StrategyRoundRobin)
		defDur(&u.RequestTimeout, 30*time.Second)
		if hc := u.HealthCheck; hc != nil {
			def(&hc.Path, "/healthz")
			defDur(&hc.Interval, 5*time.Second)
			defDur(&hc.Timeout, time.Second)
			defInt(&hc.UnhealthyThreshold, 2)
			defInt(&hc.HealthyThreshold, 2)
		}
	}

	for i := range c.Routes {
		r := &c.Routes[i]
		def(&r.Match.PathPrefix, "/")
		r.Match.Host = strings.ToLower(strings.TrimSuffix(r.Match.Host, "."))
		if r.RateLimit != nil {
			def(&r.RateLimit.Key, "ip")
		}
		if r.Inspect != nil {
			def(&r.Inspect.Mode, ModeBlock)
		}
	}
}
