package middleware

import (
	"net/http"

	"github.com/kunju004/Sentinel/internal/ratelimit"
)

// RateLimit rejects requests over the limit with 429 and a Retry-After header.
// The limiter is shared by all requests to one route; the key function decides
// who counts as "one client".
func RateLimit(l *ratelimit.Limiter, key ratelimit.KeyFunc) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ok, wait := l.Allow(key(r))
			if !ok {
				if in := InfoFrom(r.Context()); in != nil {
					in.Blocked = "rate_limit"
				}
				w.Header().Set("Retry-After", retryAfterSeconds(wait.Seconds()))
				writeJSON(w, http.StatusTooManyRequests, "rate limit exceeded", r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
