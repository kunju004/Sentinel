package upstream

import (
	"testing"

	"github.com/kunju004/Sentinel/internal/config"
)

func benchPool(b *testing.B, strategy string) *Pool {
	b.Helper()
	u := config.Upstream{Name: "p", Strategy: strategy, RequestTimeout: 1}
	for _, h := range []string{"a", "b", "c", "d", "e", "f"} {
		u.Targets = append(u.Targets, config.Target{URL: "http://" + h + ":1"})
	}
	p, err := NewPool(u, nil)
	if err != nil {
		b.Fatal(err)
	}
	p.Targets[2].healthy.Store(false) // exercise the "skip unhealthy" path
	return p
}

func BenchmarkPick_RoundRobin(b *testing.B) {
	p := benchPool(b, config.StrategyRoundRobin)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			p.Pick(nil)
		}
	})
}

func BenchmarkPick_LeastConn(b *testing.B) {
	p := benchPool(b, config.StrategyLeastConn)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			p.Pick(nil)
		}
	})
}
