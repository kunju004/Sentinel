// Package middleware contains the HTTP middleware that wraps the proxy:
// request IDs, panic recovery, access logging, rate limiting and request
// inspection.
package middleware

import (
	"context"
	"net/http"
)

// Info is per-request scratch state shared by the layers of one request.
// RequestID creates it; inner layers fill it in; AccessLog and (later)
// metrics read it after the request completes.
//
// It needs no locking: a request is handled start-to-finish on one goroutine
// (net/http runs the handler chain, and ReverseProxy, synchronously).
type Info struct {
	RequestID string
	Route     string // matched route name; "" if none
	// Blocked is set when the gateway itself rejected the request, as
	// "<layer>:<rule>" e.g. "rate_limit" or "sqli:union_select".
	Blocked string
}

type infoKey struct{}

// InfoFrom returns the request's Info, or nil if RequestID middleware is not
// installed (e.g. in unit tests of inner layers).
func InfoFrom(ctx context.Context) *Info {
	in, _ := ctx.Value(infoKey{}).(*Info)
	return in
}

// SetRoute records the matched route for logging and metrics.
func SetRoute(ctx context.Context, name string) {
	if in := InfoFrom(ctx); in != nil {
		in.Route = name
	}
}

// RequestIDOf returns the request's correlation ID, or "" if unavailable.
func RequestIDOf(ctx context.Context) string {
	if in := InfoFrom(ctx); in != nil {
		return in.RequestID
	}
	return ""
}

// Middleware wraps a handler.
type Middleware func(http.Handler) http.Handler

// Chain applies mws so that the first listed is the OUTERMOST layer:
// Chain(h, A, B) behaves as A(B(h)).
func Chain(h http.Handler, mws ...Middleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}
