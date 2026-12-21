package middleware

import (
	"log/slog"
	"net/http"
	"runtime/debug"
)

// Recover turns a handler panic into a logged 500 instead of a dropped
// connection, and keeps the process alive.
//
// http.ErrAbortHandler is re-panicked: it is net/http's sanctioned way to
// abort a response (ReverseProxy uses it when copying the body fails midway),
// and the server expects to see it.
func Recover(log *slog.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				rec := recover()
				if rec == nil {
					return
				}
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				log.LogAttrs(r.Context(), slog.LevelError, "panic in handler",
					slog.String("request_id", RequestIDOf(r.Context())),
					slog.Any("panic", rec),
					slog.String("stack", string(debug.Stack())))
				writeJSON(w, http.StatusInternalServerError, "internal error", r)
			}()
			next.ServeHTTP(w, r)
		})
	}
}
