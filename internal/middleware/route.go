package middleware

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/kunju004/Sentinel/internal/config"
	"github.com/kunju004/Sentinel/internal/ratelimit"
)

// ForRoute assembles the per-route layers requested by the route's config:
// rate limiting first (cheap, sheds floods before any body is buffered), then
// inspection. It returns h unchanged if the route configures neither.
//
// ctx scopes the limiter's background sweeper goroutine.
func ForRoute(ctx context.Context, rt config.Route, h http.Handler, log *slog.Logger) (http.Handler, error) {
	var mws []Middleware
	if rl := rt.RateLimit; rl != nil {
		key, err := ratelimit.KeyFor(rl.Key)
		if err != nil {
			return nil, err
		}
		lim := ratelimit.New(rl.Rate, rl.Burst, 0)
		go lim.Run(ctx, time.Minute)
		mws = append(mws, RateLimit(lim, key))
	}
	if in := rt.Inspect; in != nil && (in.SQLInjection || in.PathTraversal) {
		mws = append(mws, NewInspector(rt.Name, *in, log).Middleware())
	}
	return Chain(h, mws...), nil
}
