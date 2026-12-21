package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kunju004/Sentinel/internal/config"
	"github.com/kunju004/Sentinel/internal/upstream"
)

func TestAdminReadiness(t *testing.T) {
	cfg, err := config.Parse([]byte(`
upstreams:
  - {name: a, targets: [{url: "http://127.0.0.1:1"}]}
  - {name: b, targets: [{url: "http://127.0.0.1:2"}, {url: "http://127.0.0.1:3"}]}
routes: [{name: r, upstream: a}]`))
	if err != nil {
		t.Fatal(err)
	}
	pools, err := upstream.BuildPools(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mux := adminMux(pools, nil)
	code := func(path string) int {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Code
	}

	tests := []struct {
		name  string
		setup func()
		path  string
		want  int
	}{
		{"healthz is liveness only", func() { pools["a"].Targets[0].SetHealthyForTest(false) }, "/healthz", 200},
		{"readyz fails when a pool is fully down", func() {}, "/readyz", 503},
		{"readyz ok when every pool has a healthy target", func() { pools["a"].Targets[0].SetHealthyForTest(true) }, "/readyz", 200},
		{"one healthy target in a pool is enough", func() { pools["b"].Targets[0].SetHealthyForTest(false) }, "/readyz", 200},
		{"unknown path", func() {}, "/nope", 404},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup()
			if got := code(tc.path); got != tc.want {
				t.Fatalf("GET %s = %d, want %d", tc.path, got, tc.want)
			}
		})
	}
}
