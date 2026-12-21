package router

import (
	"fmt"
	"testing"

	"github.com/kunju004/Sentinel/internal/config"
)

// A table of 20 routes mixing host, wildcard and path matches. Match is a
// linear scan, which is fine for realistic route counts; this benchmark is the
// evidence (and the early warning if someone adds hundreds of routes).
func BenchmarkMatch_20Routes(b *testing.B) {
	var routes []config.Route
	for i := range 16 {
		routes = append(routes, rt("", fmt.Sprintf("/svc%d/", i)))
	}
	routes = append(routes, rt("shop.example.com", "/"), rt("*.example.com", "/static/"), rt("", "/api/v2/"), rt("", "/"))
	r := New(routes)
	b.ReportAllocs()
	for b.Loop() {
		r.Match("shop.example.com:8443", "/api/v2/users/42")
	}
}
