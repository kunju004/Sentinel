package ratelimit

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
)

// KeyFunc derives the rate-limit key (the "client") from a request.
type KeyFunc func(*http.Request) string

// KeyFor builds a KeyFunc from the config spec: "ip" or "header:<Name>".
//
// "ip" uses the TCP peer address, NOT X-Forwarded-For: Sentinel is the edge, so
// XFF is attacker-controlled. (Behind another trusted proxy you would key on a
// header that proxy sets, via "header:<Name>".)
//
// A missing header falls back to the peer IP, so omitting the header cannot
// bypass the limit.
func KeyFor(spec string) (KeyFunc, error) {
	if spec == "ip" {
		return ClientIP, nil
	}
	if name, ok := strings.CutPrefix(spec, "header:"); ok && name != "" {
		return func(r *http.Request) string {
			if v := r.Header.Get(name); v != "" {
				return "h:" + v
			}
			return ClientIP(r)
		}, nil
	}
	return nil, fmt.Errorf("invalid rate limit key %q", spec)
}

// ClientIP returns the peer address as a limiter key. IPv4-mapped IPv6 is
// unmapped, and IPv6 addresses are truncated to their /64: a single host
// commonly owns an entire /64, so per-address keys would let it dodge the
// limit by rotating addresses.
func ClientIP(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	a := ap.Addr().Unmap()
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.Addr().String()
		}
	}
	return a.String()
}
