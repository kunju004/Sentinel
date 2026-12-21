package router

import (
	"testing"

	"github.com/kunju004/Sentinel/internal/config"
)

func rt(host, prefix string) config.Route {
	return config.Route{Match: config.Match{Host: host, PathPrefix: prefix}}
}

func TestMatch(t *testing.T) {
	routes := []config.Route{
		0: rt("", "/"),                     // catch-all
		1: rt("", "/api/"),                 // path only
		2: rt("", "/api/v2/"),              // longer path
		3: rt("shop.example.com", "/"),     // exact host, short prefix
		4: rt("*.example.com", "/api/"),    // wildcard host
		5: rt("shop.example.com", "/api/"), // exact host, same prefix as 4
	}
	r := New(routes)

	tests := []struct {
		name       string
		host, path string
		want       int // -1 = no match
	}{
		{"catch-all", "other.org", "/x", 0},
		{"longest prefix wins", "other.org", "/api/v2/users", 2},
		{"shorter prefix", "other.org", "/api/v1/users", 1},
		{"exact host beats path-only", "shop.example.com", "/index", 3},
		{"exact host + longer prefix", "shop.example.com", "/api/x", 5},
		{"wildcard beats no-host at same prefix", "blog.example.com", "/api/x", 4},
		{"wildcard host falls to catch-all when prefix misses", "blog.example.com", "/index", 0},
		{"wildcard is one label only", "a.b.example.com", "/api/x", 1},
		{"wildcard does not match apex", "example.com", "/api/x", 1},
		{"port stripped", "shop.example.com:8443", "/index", 3},
		{"case-insensitive", "SHOP.Example.COM", "/index", 3},
		{"trailing dot", "shop.example.com.", "/index", 3},
		{"ipv6 literal with port", "[::1]:8080", "/x", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := r.Match(tc.host, tc.path)
			if !ok || got != tc.want {
				t.Fatalf("Match(%q,%q) = %d,%v want %d", tc.host, tc.path, got, ok, tc.want)
			}
		})
	}
}

func TestMatch_NoMatch(t *testing.T) {
	r := New([]config.Route{rt("a.com", "/")})
	if _, ok := r.Match("b.com", "/"); ok {
		t.Fatal("expected no match for unknown host")
	}
}

func TestMatch_TieGoesToEarlierRoute(t *testing.T) {
	r := New([]config.Route{rt("", "/x/"), rt("", "/x/")})
	if got, _ := r.Match("h", "/x/y"); got != 0 {
		t.Fatalf("tie should pick first route, got %d", got)
	}
}
