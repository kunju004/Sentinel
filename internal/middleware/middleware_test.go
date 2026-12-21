package middleware

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidID(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"abc-123_DEF.x", true},
		{strings.Repeat("a", 64), true},
		{strings.Repeat("a", 65), false},
		{"", false},
		{"has space", false},
		{"semi;colon", false},
		{"new\nline", false},
		{"cr\rlf", false},
		{"unicodé", false},
		{`quote"`, false},
		{"<script>", false},
	}
	for _, tc := range tests {
		if got := validID(tc.in); got != tc.want {
			t.Errorf("validID(%q)=%v want %v", tc.in, got, tc.want)
		}
	}
}

func TestRequestID_GenerateAndPropagate(t *testing.T) {
	var seen string
	h := RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get(HeaderRequestID)
		if RequestIDOf(r.Context()) != seen {
			t.Errorf("context ID %q != header ID %q", RequestIDOf(r.Context()), seen)
		}
	}))

	tests := []struct {
		name, in string
		wantSame bool
	}{
		{"missing -> generated", "", false},
		{"valid client id kept", "trace-abc.123", true},
		{"invalid client id replaced", "bad id!", false},
		{"too long replaced", strings.Repeat("x", 200), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			if tc.in != "" {
				req.Header.Set(HeaderRequestID, tc.in)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if got := rec.Header().Get(HeaderRequestID); got != seen || got == "" {
				t.Fatalf("response ID %q, upstream-facing ID %q", got, seen)
			}
			if tc.wantSame && seen != tc.in {
				t.Fatalf("ID changed: %q -> %q", tc.in, seen)
			}
			if !tc.wantSame && (seen == tc.in || len(seen) != 32) {
				t.Fatalf("expected fresh 32-hex ID, got %q", seen)
			}
		})
	}
}

func TestNewID_Unique(t *testing.T) {
	seen := map[string]bool{}
	for range 10000 {
		id := newID()
		if seen[id] {
			t.Fatalf("duplicate id %s", id)
		}
		seen[id] = true
	}
}

func TestRecover(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic("boom") }),
		RequestID, Recover(log))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 500 {
		t.Fatalf("status %d", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] == "" || body["request_id"] == "" {
		t.Fatalf("body %q (%v)", rec.Body.String(), err)
	}
	if strings.Contains(rec.Body.String(), "boom") {
		t.Fatal("panic value must not leak to the client")
	}
	if !strings.Contains(logs.String(), "boom") || !strings.Contains(logs.String(), "stack") {
		t.Fatalf("panic and stack must be logged: %s", logs.String())
	}
}

func TestRecover_AbortHandlerRepanics(t *testing.T) {
	h := Recover(slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic(http.ErrAbortHandler) }))
	defer func() {
		if r := recover(); r != http.ErrAbortHandler {
			t.Fatalf("expected ErrAbortHandler to propagate, got %v", r)
		}
	}()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
}

func TestStatusRecorder(t *testing.T) {
	t.Run("implicit 200 and byte count", func(t *testing.T) {
		rec := &statusRecorder{ResponseWriter: httptest.NewRecorder()}
		rec.Write([]byte("hello"))
		rec.Write([]byte("!!"))
		if rec.status != 200 || rec.bytes != 7 {
			t.Fatalf("status=%d bytes=%d", rec.status, rec.bytes)
		}
	})
	t.Run("first final status wins, 1xx ignored", func(t *testing.T) {
		rec := &statusRecorder{ResponseWriter: httptest.NewRecorder()}
		rec.WriteHeader(103)
		if rec.status != 0 {
			t.Fatalf("103 recorded as final: %d", rec.status)
		}
		rec.WriteHeader(404)
		if rec.status != 404 {
			t.Fatal("404 not recorded")
		}
	})
	t.Run("101 is final", func(t *testing.T) {
		rec := &statusRecorder{ResponseWriter: httptest.NewRecorder()}
		rec.WriteHeader(101)
		if rec.status != 101 {
			t.Fatalf("status %d", rec.status)
		}
	})
	t.Run("flush and unwrap reach the real writer", func(t *testing.T) {
		under := httptest.NewRecorder()
		rec := &statusRecorder{ResponseWriter: under}
		if err := http.NewResponseController(rec).Flush(); err != nil {
			t.Fatalf("ResponseController cannot flush through recorder: %v", err)
		}
		rec.Flush()
		if !under.Flushed {
			t.Fatal("underlying writer was not flushed")
		}
	})
}

func TestRetryAfterSeconds(t *testing.T) {
	tests := []struct {
		in   float64
		want string
	}{{0, "1"}, {0.01, "1"}, {1, "1"}, {1.01, "2"}, {2.5, "3"}, {59.9, "60"}}
	for _, tc := range tests {
		if got := retryAfterSeconds(tc.in); got != tc.want {
			t.Errorf("retryAfterSeconds(%v)=%s want %s", tc.in, got, tc.want)
		}
	}
}

func TestBodyKind(t *testing.T) {
	tests := []struct {
		mt   string
		want bodyType
	}{
		{"application/x-www-form-urlencoded", bodyForm},
		{"application/json", bodyJSON},
		{"application/vnd.api+json", bodyJSON},
		{"text/plain", bodyText},
		{"text/xml", bodyText},
		{"application/xml", bodyText},
		{"application/soap+xml", bodyText},
		{"multipart/form-data", bodySkip},
		{"application/octet-stream", bodySkip},
		{"image/png", bodySkip},
		{"", bodySkip},
	}
	for _, tc := range tests {
		if got := bodyKind(tc.mt); got != tc.want {
			t.Errorf("bodyKind(%q)=%v want %v", tc.mt, got, tc.want)
		}
	}
}

func BenchmarkNewID(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		newID()
	}
}

func BenchmarkValidID(b *testing.B) {
	for b.Loop() {
		validID("0123456789abcdef0123456789abcdef")
	}
}
