package middleware

import (
	"log/slog"
	"net"
	"net/http"
	"time"
)

// AccessLog writes one structured JSON line per request, after it completes,
// and reports the same facts to obs (may be nil) so logs and metrics can never
// disagree about status or duration.
//
// The query string is deliberately NOT logged: it routinely carries tokens and
// personal data. The path, route, status, size, latency and request ID are
// enough to correlate with upstream logs via X-Request-ID.
func AccessLog(log *slog.Logger, obs Observer) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			if obs != nil {
				obs.Begin()
			}
			rec := &statusRecorder{ResponseWriter: w}
			next.ServeHTTP(rec, r)
			elapsed := time.Since(start)

			status := rec.status
			if status == 0 {
				status = http.StatusOK
			}
			level := slog.LevelInfo
			if status >= 500 {
				level = slog.LevelWarn
			}
			attrs := []slog.Attr{
				slog.String("request_id", RequestIDOf(r.Context())),
				slog.String("method", r.Method),
				slog.String("host", r.Host),
				slog.String("path", r.URL.Path),
				slog.Int("status", status),
				slog.Int64("bytes", rec.bytes),
				slog.Float64("duration_ms", float64(elapsed.Microseconds())/1000),
				slog.String("remote_ip", remoteIP(r.RemoteAddr)),
				slog.String("user_agent", r.UserAgent()),
			}
			if in := InfoFrom(r.Context()); in != nil {
				attrs = append(attrs, slog.String("route", in.Route))
				if in.Blocked != "" {
					attrs = append(attrs, slog.String("blocked_by", in.Blocked))
				}
			}
			log.LogAttrs(r.Context(), level, "request", attrs...)

			if obs != nil {
				o := Observation{Method: r.Method, Status: status, Bytes: rec.bytes, Duration: elapsed}
				if in := InfoFrom(r.Context()); in != nil {
					o.Route, o.Blocked = in.Route, in.Blocked
				}
				obs.End(o)
			}
		})
	}
}

func remoteIP(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// statusRecorder captures the final status code and bytes written.
//
// It implements Unwrap so http.ResponseController (used by ReverseProxy for
// Flush and for Hijack on protocol upgrades) can reach the real writer, and
// Flush directly so plain http.Flusher type assertions keep working. Without
// these, wrapping the writer would silently break streaming and WebSockets.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (s *statusRecorder) WriteHeader(code int) {
	// 1xx informational responses (e.g. 103) are not the final status, except
	// 101 which ends the HTTP exchange for upgrades.
	if s.status == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
