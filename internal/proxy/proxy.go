// Package proxy is the data-plane handler: it matches a request to a route and
// forwards it through that route's upstream pool using
// net/http/httputil.ReverseProxy.
//
// Division of labour:
//   - ReverseProxy does the HTTP mechanics (hop-by-hop headers, streaming,
//     trailers, upgrades, flushing).
//   - Pool (an http.RoundTripper) does target selection and failover.
//   - This package glues them together and maps failures to status codes.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"

	"github.com/kunju004/Sentinel/internal/config"
	"github.com/kunju004/Sentinel/internal/middleware"
	"github.com/kunju004/Sentinel/internal/router"
	"github.com/kunju004/Sentinel/internal/upstream"
)

// StatusClientClosedRequest is nginx's non-standard 499, used when the client
// went away before the upstream answered. Never actually received by the
// client, but it makes logs and metrics distinguish it from real 5xx.
const StatusClientClosedRequest = 499

// placeholderHost is a syntactically valid host for the outbound URL. The Pool
// replaces it with the chosen target; it never reaches the network.
const placeholderHost = "upstream.invalid"

// Handler routes requests to per-route reverse proxies. It is immutable after
// New and safe for concurrent use.
type Handler struct {
	router   *router.Router
	routes   []*routeProxy
	maxBody  int64
	log      *slog.Logger
	notFound http.Handler
}

type routeProxy struct {
	name string
	h    http.Handler // the ReverseProxy, optionally wrapped by per-route middleware
}

// WrapFunc lets the caller add per-route middleware (rate limiting,
// inspection) around a route's reverse proxy. It runs once per route at
// startup, never per request.
type WrapFunc func(rt config.Route, h http.Handler) (http.Handler, error)

// RouteName reports which route matched, for logging and metrics. It returns
// "" when nothing matches.
func (h *Handler) RouteName(r *http.Request) string {
	if i, ok := h.router.Match(r.Host, r.URL.Path); ok {
		return h.routes[i].name
	}
	return ""
}

// New builds the handler. pools must contain every upstream named by a route
// (guaranteed by config validation).
func New(cfg *config.Config, pools map[string]*upstream.Pool, log *slog.Logger, wrap WrapFunc) (*Handler, error) {
	h := &Handler{
		router:  router.New(cfg.Routes),
		maxBody: cfg.Limits.MaxBodyBytes,
		log:     log,
		notFound: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeError(w, http.StatusNotFound, "no route matches this request")
		}),
	}
	bufs := &bufferPool{p: sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}}
	for _, rt := range cfg.Routes {
		pool := pools[rt.Upstream]
		strip := rt.StripPrefix
		rp := &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.Out.URL.Scheme, pr.Out.URL.Host = "http", placeholderHost
				// Empty Host => the transport sends the chosen target's
				// own host, which is what virtual-hosted upstreams expect.
				pr.Out.Host = ""
				if strip != "" {
					stripPrefix(pr.Out.URL, strip)
				}
				// Replaces any client-supplied Forwarded/X-Forwarded-*
				// (ReverseProxy removes them before Rewrite runs), so a
				// client cannot spoof its address to the upstream.
				pr.SetXForwarded()
			},
			Transport:    pool,
			BufferPool:   bufs,
			ErrorHandler: h.errorHandler(rt.Name, pool.Name),
		}
		var next http.Handler = rp
		if wrap != nil {
			var err error
			if next, err = wrap(rt, rp); err != nil {
				return nil, fmt.Errorf("route %q: %w", rt.Name, err)
			}
		}
		h.routes = append(h.routes, &routeProxy{name: rt.Name, h: next})
	}
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	i, ok := h.router.Match(r.Host, r.URL.Path)
	if !ok {
		h.notFound.ServeHTTP(w, r)
		return
	}
	if h.maxBody > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, h.maxBody)
	}
	middleware.SetRoute(r.Context(), h.routes[i].name)
	h.routes[i].h.ServeHTTP(w, r)
}

func (h *Handler) errorHandler(route, pool string) func(http.ResponseWriter, *http.Request, error) {
	return func(w http.ResponseWriter, r *http.Request, err error) {
		status, msg := StatusFor(err)
		h.log.LogAttrs(r.Context(), slog.LevelWarn, "proxy error",
			slog.String("request_id", middleware.RequestIDOf(r.Context())),
			slog.String("route", route), slog.String("upstream", pool),
			slog.Int("status", status), slog.String("error", err.Error()))
		if status == StatusClientClosedRequest {
			// Nobody is listening; just record the status for access logs.
			w.WriteHeader(status)
			return
		}
		writeError(w, status, msg)
	}
}

// StatusFor maps a proxy/transport error to the response we send.
func StatusFor(err error) (int, string) {
	var tooBig *http.MaxBytesError
	var ne net.Error
	switch {
	case errors.Is(err, upstream.ErrNoHealthyUpstream):
		return http.StatusServiceUnavailable, "no healthy upstream"
	case errors.As(err, &tooBig):
		return http.StatusRequestEntityTooLarge, "request body too large"
	case errors.Is(err, context.Canceled):
		return StatusClientClosedRequest, "client closed request"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return http.StatusGatewayTimeout, "upstream timed out"
	}
	return http.StatusBadGateway, "bad gateway"
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	// msg is always one of our own constant strings: no escaping needed.
	w.Write([]byte(`{"error":"` + msg + `"}` + "\n"))
}

// stripPrefix removes prefix from the URL path (and RawPath, keeping them
// consistent) and guarantees a leading slash.
func stripPrefix(u *url.URL, prefix string) {
	if !strings.HasPrefix(u.Path, prefix) {
		return
	}
	u.Path = ensureSlash(strings.TrimPrefix(u.Path, prefix))
	if u.RawPath != "" {
		if strings.HasPrefix(u.RawPath, prefix) {
			u.RawPath = ensureSlash(strings.TrimPrefix(u.RawPath, prefix))
		} else {
			u.RawPath = "" // cannot be kept consistent; let Path be re-encoded
		}
	}
}

func ensureSlash(s string) string {
	if strings.HasPrefix(s, "/") {
		return s
	}
	return "/" + s
}

// bufferPool lets ReverseProxy reuse its 32 KiB copy buffers instead of
// allocating one per response, which matters at high request rates.
type bufferPool struct{ p sync.Pool }

func (b *bufferPool) Get() []byte  { return *(b.p.Get().(*[]byte)) }
func (b *bufferPool) Put(x []byte) { b.p.Put(&x) }
