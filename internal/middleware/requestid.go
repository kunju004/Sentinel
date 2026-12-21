package middleware

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"math/rand/v2"
	"net/http"
)

// HeaderRequestID is the correlation header, read from clients and sent to
// upstreams and back to clients.
const HeaderRequestID = "X-Request-ID"

const maxIDLen = 64

// RequestID ensures every request has a correlation ID. A client-supplied ID
// is honoured (so a trace can span services) only if it is short and made of
// safe characters; otherwise a fresh one replaces it. Validation matters
// because the value is echoed into response headers and log lines: without it
// a client could inject CR/LF (response splitting) or flood logs.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(HeaderRequestID)
		if !validID(id) {
			id = newID()
		}
		r.Header.Set(HeaderRequestID, id) // forwarded to the upstream
		w.Header().Set(HeaderRequestID, id)
		ctx := context.WithValue(r.Context(), infoKey{}, &Info{RequestID: id})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func validID(s string) bool {
	if s == "" || len(s) > maxIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// newID returns 128 random bits as 32 hex chars. It uses math/rand/v2's
// global generator (per-thread ChaCha8, seeded from the OS) rather than
// crypto/rand: correlation IDs need uniqueness, not secrecy, and this avoids a
// syscall per request.
func newID() string {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], rand.Uint64())
	binary.BigEndian.PutUint64(b[8:], rand.Uint64())
	return hex.EncodeToString(b[:])
}
