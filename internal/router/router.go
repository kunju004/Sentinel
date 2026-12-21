// Package router selects which configured route serves a request.
//
// Precedence (documented because it is the part people ask about):
//  1. Host specificity: exact host > wildcard host ("*.example.com") > no host.
//  2. Longest matching path prefix.
//  3. Earlier position in the config file.
//
// The Router is immutable after New, so Match is safe for concurrent use
// without locking.
package router

import (
	"net"
	"strings"

	"github.com/kunju004/Sentinel/internal/config"
)

type entry struct {
	index    int    // index into the config's route slice
	host     string // lowercase; for wildcards, the suffix after "*" (".example.com")
	wildcard bool
	prefix   string
}

// Router holds the compiled route table.
type Router struct{ entries []entry }

// New compiles routes. Host values are expected to be already normalized and
// validated by the config package.
func New(routes []config.Route) *Router {
	r := &Router{entries: make([]entry, 0, len(routes))}
	for i, rt := range routes {
		e := entry{index: i, host: rt.Match.Host, prefix: rt.Match.PathPrefix}
		if suffix, ok := strings.CutPrefix(rt.Match.Host, "*"); ok {
			e.host, e.wildcard = suffix, true
		}
		r.entries = append(r.entries, e)
	}
	return r
}

// Match returns the index of the best route for the request host and path.
func (r *Router) Match(host, path string) (int, bool) {
	host = normalizeHost(host)
	best, bestScore, bestLen := -1, -1, -1
	for _, e := range r.entries {
		score, ok := e.hostScore(host)
		if !ok || !strings.HasPrefix(path, e.prefix) {
			continue
		}
		// Strictly greater: on a tie the earlier route wins.
		if score > bestScore || (score == bestScore && len(e.prefix) > bestLen) {
			best, bestScore, bestLen = e.index, score, len(e.prefix)
		}
	}
	return best, best >= 0
}

// hostScore: 2 exact, 1 wildcard, 0 any-host; ok=false if the route's host
// constraint does not match.
func (e entry) hostScore(host string) (int, bool) {
	switch {
	case e.host == "":
		return 0, true
	case e.wildcard:
		// "*.example.com" matches exactly one extra label: "a.example.com"
		// but not "example.com" or "a.b.example.com".
		label, ok := strings.CutSuffix(host, e.host)
		if ok && label != "" && !strings.Contains(label, ".") {
			return 1, true
		}
		return 0, false
	case e.host == host:
		return 2, true
	}
	return 0, false
}

// normalizeHost lowercases and strips the port and any trailing dot.
func normalizeHost(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}
