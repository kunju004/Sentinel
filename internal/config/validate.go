package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// Validate checks cross-field and cross-section invariants. It reports every
// problem at once (errors.Join) so an operator fixes the file in one pass.
func (c *Config) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		bad("log.level %q: must be debug, info, warn or error", c.Log.Level)
	}
	if c.Limits.MaxBodyBytes < 0 {
		bad("limits.max_body_bytes: must be >= 0")
	}

	if t := c.TLS; t != nil {
		if t.CertFile == "" || t.KeyFile == "" {
			bad("tls: cert_file and key_file are both required")
		}
		if t.MinVersion != "1.2" && t.MinVersion != "1.3" {
			bad("tls.min_version %q: must be \"1.2\" or \"1.3\"", t.MinVersion)
		}
	}

	pools := make(map[string]bool, len(c.Upstreams))
	for i, u := range c.Upstreams {
		p := fmt.Sprintf("upstreams[%d]", i)
		if !nameRE.MatchString(u.Name) {
			bad("%s.name %q: must match %s", p, u.Name, nameRE)
		} else if pools[u.Name] {
			bad("%s.name %q: duplicate upstream", p, u.Name)
		}
		pools[u.Name] = true

		if u.Strategy != StrategyRoundRobin && u.Strategy != StrategyLeastConn {
			bad("%s.strategy %q: must be %s or %s", p, u.Strategy, StrategyRoundRobin, StrategyLeastConn)
		}
		if len(u.Targets) == 0 {
			bad("%s.targets: at least one target is required", p)
		}
		for j, t := range u.Targets {
			if err := validateTargetURL(t.URL); err != nil {
				bad("%s.targets[%d].url %q: %v", p, j, t.URL, err)
			}
		}
		if u.Retries < 0 || u.Retries >= max(len(u.Targets), 1) {
			bad("%s.retries %d: must be between 0 and %d (targets-1)", p, u.Retries, max(len(u.Targets)-1, 0))
		}
		if u.RequestTimeout <= 0 {
			bad("%s.request_timeout: must be > 0", p)
		}
		if hc := u.HealthCheck; hc != nil {
			if !strings.HasPrefix(hc.Path, "/") {
				bad("%s.health_check.path %q: must start with /", p, hc.Path)
			}
			if hc.Interval <= 0 || hc.Timeout <= 0 {
				bad("%s.health_check: interval and timeout must be > 0", p)
			} else if hc.Timeout >= hc.Interval {
				bad("%s.health_check: timeout (%s) must be < interval (%s)", p, hc.Timeout, hc.Interval)
			}
			if hc.UnhealthyThreshold < 1 || hc.HealthyThreshold < 1 {
				bad("%s.health_check: thresholds must be >= 1", p)
			}
		}
		if t := u.TLS; t != nil && (t.CertFile == "") != (t.KeyFile == "") {
			bad("%s.tls: cert_file and key_file must be set together", p)
		}
	}

	routeNames := make(map[string]bool, len(c.Routes))
	for i, r := range c.Routes {
		p := fmt.Sprintf("routes[%d]", i)
		if !nameRE.MatchString(r.Name) {
			bad("%s.name %q: must match %s", p, r.Name, nameRE)
		} else if routeNames[r.Name] {
			bad("%s.name %q: duplicate route", p, r.Name)
		}
		routeNames[r.Name] = true

		if !pools[r.Upstream] {
			bad("%s.upstream %q: no such upstream", p, r.Upstream)
		}
		if !strings.HasPrefix(r.Match.PathPrefix, "/") {
			bad("%s.match.path_prefix %q: must start with /", p, r.Match.PathPrefix)
		}
		if err := validateHost(r.Match.Host); err != nil {
			bad("%s.match.host %q: %v", p, r.Match.Host, err)
		}
		if r.StripPrefix != "" && !strings.HasPrefix(r.StripPrefix, "/") {
			bad("%s.strip_prefix %q: must start with /", p, r.StripPrefix)
		}
		if rl := r.RateLimit; rl != nil {
			if rl.Rate <= 0 {
				bad("%s.rate_limit.rate: must be > 0", p)
			}
			if rl.Burst < 1 {
				bad("%s.rate_limit.burst: must be >= 1", p)
			}
			if rl.Key != "ip" && !(strings.HasPrefix(rl.Key, "header:") && len(rl.Key) > len("header:")) {
				bad("%s.rate_limit.key %q: must be \"ip\" or \"header:<Name>\"", p, rl.Key)
			}
		}
		if in := r.Inspect; in != nil {
			if in.Mode != ModeBlock && in.Mode != ModeLogOnly {
				bad("%s.inspect.mode %q: must be %s or %s", p, in.Mode, ModeBlock, ModeLogOnly)
			}
		}
	}
	return errors.Join(errs...)
}

func validateTargetURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("scheme must be http or https")
	}
	if u.Host == "" {
		return errors.New("missing host")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return errors.New("must not contain a path or query (use routes to shape paths)")
	}
	return nil
}

// validateHost accepts "", "example.com" or "*.example.com" (no port).
func validateHost(h string) error {
	if h == "" {
		return nil
	}
	if strings.ContainsAny(h, "/: ") {
		return errors.New("must be a bare hostname without port or path")
	}
	if rest, ok := strings.CutPrefix(h, "*."); ok {
		if rest == "" || strings.Contains(rest, "*") {
			return errors.New("wildcard must be a single leading \"*.\" label")
		}
		return nil
	}
	if strings.Contains(h, "*") {
		return errors.New("wildcard only allowed as leading \"*.\"")
	}
	return nil
}
