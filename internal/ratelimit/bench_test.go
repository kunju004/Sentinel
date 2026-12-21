package ratelimit

import (
	"fmt"
	"sync/atomic"
	"testing"
)

// One hot key, all CPUs contending: the worst case for the per-shard mutex.
func BenchmarkAllow_OneKeyParallel(b *testing.B) {
	l := New(1e9, 1<<30, 0)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			l.Allow("hot")
		}
	})
}

// Many distinct keys: contention spreads over the 64 shards.
func BenchmarkAllow_ManyKeysParallel(b *testing.B) {
	l := New(1e9, 1<<30, 0)
	keys := make([]string, 4096)
	for i := range keys {
		keys[i] = fmt.Sprintf("203.0.113.%d:%d", i%256, i)
	}
	var n atomic.Uint64
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		i := n.Add(1) * 7919
		for pb.Next() {
			i++
			l.Allow(keys[i%uint64(len(keys))])
		}
	})
}

func BenchmarkAllow_Serial(b *testing.B) {
	l := New(1e9, 1<<30, 0)
	b.ReportAllocs()
	for b.Loop() {
		l.Allow("k")
	}
}
