package upstream

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/kunju004/Sentinel/internal/config"
	"github.com/kunju004/Sentinel/internal/tlsutil"
)

// NewTransport builds the connection-pooling transport for one upstream.
// Choices worth knowing:
//   - Proxy is nil: the upstream hop must never be routed via HTTP(S)_PROXY.
//   - MaxIdleConnsPerHost is raised well above the default of 2; with the
//     default, a busy gateway constantly closes and re-dials connections.
//   - ResponseHeaderTimeout bounds time-to-first-byte, not total transfer, so
//     long downloads and streams are not killed.
func NewTransport(u config.Upstream) (*http.Transport, error) {
	tcfg, err := tlsutil.Upstream(u.TLS)
	if err != nil {
		return nil, fmt.Errorf("upstream %q: %w", u.Name, err)
	}
	return &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   2 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:       tcfg,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: u.RequestTimeout,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       90 * time.Second,
	}, nil
}

// BuildPools creates one pool (with its own transport) per configured upstream.
func BuildPools(cfg *config.Config) (map[string]*Pool, error) {
	pools := make(map[string]*Pool, len(cfg.Upstreams))
	for _, u := range cfg.Upstreams {
		tr, err := NewTransport(u)
		if err != nil {
			return nil, err
		}
		p, err := NewPool(u, tr)
		if err != nil {
			return nil, err
		}
		pools[u.Name] = p
	}
	return pools, nil
}

// RoundTrip picks a target, rewrites the request's scheme/host to it, and
// sends it. On a connect-phase failure it fails over to another healthy target.
//
// Retry safety: we retry only when ALL of these hold:
//   - the error is a dial error (TCP connect failed, so nothing was sent),
//   - the method is idempotent,
//   - the request has no body (nothing to replay),
//   - the caller's context is still live,
//   - we have retry budget left.
//
// A response (even a 5xx) is never retried: the upstream may have already
// acted on the request.
func (p *Pool) RoundTrip(req *http.Request) (*http.Response, error) {
	canRetry := p.Retries > 0 && idempotent(req.Method) && (req.Body == nil || req.Body == http.NoBody)

	var triedBuf [4]*Target
	tried := triedBuf[:0]
	var lastErr error

	for attempt := 0; ; attempt++ {
		t := p.Pick(tried)
		if t == nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, ErrNoHealthyUpstream
		}

		// RoundTrippers must not mutate the caller's request: shallow-copy it
		// and give the copy its own URL.
		out := new(http.Request)
		*out = *req
		u := *req.URL
		u.Scheme, u.Host = t.URL.Scheme, t.URL.Host
		out.URL = &u

		t.inflight.Add(1)
		resp, err := p.transport.RoundTrip(out)
		if err != nil {
			t.inflight.Add(-1)
			if canRetry && attempt < p.Retries && isDialError(err) && req.Context().Err() == nil {
				tried = append(tried, t)
				lastErr = err
				continue
			}
			return nil, err
		}
		if resp.StatusCode == http.StatusSwitchingProtocols {
			// Upgraded connections (WebSocket) need resp.Body to stay an
			// io.ReadWriteCloser, which a wrapper would break. They are not
			// counted as in-flight for least_conn.
			t.inflight.Add(-1)
			return resp, nil
		}
		resp.Body = &countedBody{ReadCloser: resp.Body, t: t}
		return resp, nil
	}
}

func idempotent(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}

func isDialError(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// countedBody decrements the target's in-flight count exactly once, when the
// response body is closed (i.e. when the proxied response has fully streamed).
type countedBody struct {
	io.ReadCloser
	t    *Target
	once sync.Once
}

func (b *countedBody) Close() error {
	b.once.Do(func() { b.t.inflight.Add(-1) })
	return b.ReadCloser.Close()
}
