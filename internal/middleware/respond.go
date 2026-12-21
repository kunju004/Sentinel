package middleware

import (
	"net/http"
	"strconv"
)

// writeJSON sends a small JSON error. msg must be a constant of ours (never
// client data), so no escaping is needed. The request ID is included so a
// client can quote it in a bug report.
func writeJSON(w http.ResponseWriter, status int, msg string, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	body := `{"error":"` + msg + `"`
	if id := RequestIDOf(r.Context()); id != "" {
		body += `,"request_id":"` + id + `"` // id is validated or generated: safe charset
	}
	w.Write([]byte(body + "}\n"))
}

func retryAfterSeconds(d float64) string {
	s := int(d)
	if float64(s) < d {
		s++ // round up: never tell a client to retry too early
	}
	if s < 1 {
		s = 1
	}
	return strconv.Itoa(s)
}
