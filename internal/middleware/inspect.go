package middleware

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/kunju004/Sentinel/internal/config"
	"github.com/kunju004/Sentinel/internal/inspect"
)

// DefaultMaxInspectBody is how much request body we are willing to buffer for
// inspection. Bodies larger than this on an inspected content type are
// REJECTED (413) in block mode rather than partially inspected: scanning only
// a prefix would let an attacker hide a payload behind padding.
const DefaultMaxInspectBody = 64 << 10

// Inspector scans requests for SQL injection and path traversal.
type Inspector struct {
	SQL, Traversal bool
	LogOnly        bool
	MaxBody        int64
	Route          string
	Log            *slog.Logger
}

// NewInspector builds an Inspector from a route's config.
func NewInspector(route string, c config.Inspect, log *slog.Logger) *Inspector {
	return &Inspector{
		SQL: c.SQLInjection, Traversal: c.PathTraversal,
		LogOnly: c.Mode == config.ModeLogOnly,
		MaxBody: DefaultMaxInspectBody,
		Route:   route, Log: log,
	}
}

// Middleware returns the HTTP layer.
func (in *Inspector) Middleware() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f, hit, err := in.scan(r)
			switch {
			case errors.Is(err, errBodyTooLarge):
				in.report(r, "body_too_large", "body", "", "", true)
				if !in.LogOnly {
					markBlocked(r, "inspect:body_too_large")
					writeJSON(w, http.StatusRequestEntityTooLarge, "request body too large to inspect", r)
					return
				}
			case err != nil:
				var tooBig *http.MaxBytesError
				if errors.As(err, &tooBig) {
					writeJSON(w, http.StatusRequestEntityTooLarge, "request body too large", r)
				} else {
					writeJSON(w, http.StatusBadRequest, "could not read request body", r)
				}
				return
			case hit:
				in.report(r, f.Kind, f.Where, f.Rule, f.Sample, false)
				if !in.LogOnly {
					markBlocked(r, f.Kind+":"+f.Rule)
					writeJSON(w, http.StatusForbidden, "request blocked", r)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func markBlocked(r *http.Request, why string) {
	if info := InfoFrom(r.Context()); info != nil {
		info.Blocked = why
	}
}

func (in *Inspector) report(r *http.Request, kind, where, rule, sample string, oversize bool) {
	msg := "request blocked by inspection"
	if in.LogOnly {
		msg = "inspection match (log_only, not blocked)"
	}
	attrs := []slog.Attr{
		slog.String("request_id", RequestIDOf(r.Context())),
		slog.String("route", in.Route),
		slog.String("kind", kind),
		slog.String("where", where),
		slog.String("rule", rule),
	}
	if sample != "" {
		// slog's JSON handler escapes this, so a payload cannot forge log lines.
		attrs = append(attrs, slog.String("sample", sample))
	}
	in.Log.LogAttrs(r.Context(), slog.LevelWarn, msg, attrs...)
}

var errBodyTooLarge = errors.New("body exceeds inspection limit")

// scan checks, in order of cost: path, query, selected headers, body.
func (in *Inspector) scan(r *http.Request) (inspect.Finding, bool, error) {
	pathOpts := inspect.Opts{SQL: in.SQL, Traversal: in.Traversal, StrictTravers: true}
	valOpts := inspect.Opts{SQL: in.SQL, Traversal: in.Traversal}

	if f, ok := inspect.Check(r.URL.Path, inspect.WherePath, pathOpts); ok {
		return f, true, nil
	}
	if q := r.URL.RawQuery; q != "" {
		if f, ok := in.scanForm(q, inspect.WhereQuery, pathOpts); ok {
			return f, true, nil
		}
	}
	// Headers commonly echoed into SQL by sloppy apps. SQLi only; traversal in
	// these is meaningless. Accept/Content-* etc. are skipped to avoid noise.
	if in.SQL {
		for _, h := range [...]string{"User-Agent", "Referer", "Cookie"} {
			if v := r.Header.Get(h); v != "" {
				if f, ok := inspect.Check(v, inspect.WhereHeader, inspect.Opts{SQL: true}); ok {
					return f, true, nil
				}
			}
		}
	}
	return in.scanBody(r, valOpts)
}

// scanForm checks every key and value of a urlencoded string. If the string
// does not parse cleanly (e.g. a bare ';', which net/url rejects) we also scan
// it raw, so malformed syntax cannot be used to hide a payload.
func (in *Inspector) scanForm(raw, where string, o inspect.Opts) (inspect.Finding, bool) {
	vals, err := url.ParseQuery(raw)
	for k, vs := range vals {
		if f, ok := inspect.Check(k, where, o); ok {
			return f, true
		}
		for _, v := range vs {
			if f, ok := inspect.Check(v, where, o); ok {
				return f, true
			}
		}
	}
	if err != nil {
		return inspect.Check(raw, where, o)
	}
	return inspect.Finding{}, false
}

func (in *Inspector) scanBody(r *http.Request, o inspect.Opts) (inspect.Finding, bool, error) {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return inspect.Finding{}, false, nil
	}
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	kind := bodyKind(mt)
	if kind == bodySkip {
		return inspect.Finding{}, false, nil // binary/multipart: not inspected
	}

	// Read at most MaxBody+1 bytes: the extra byte tells us "too large".
	buf, err := io.ReadAll(io.LimitReader(r.Body, in.MaxBody+1))
	// Always give the upstream the full body back: what we buffered followed by
	// whatever we did not read. Closing still closes the original.
	r.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(buf), r.Body), orig: r.Body}
	if err != nil {
		return inspect.Finding{}, false, err
	}
	if int64(len(buf)) > in.MaxBody {
		return inspect.Finding{}, false, errBodyTooLarge
	}

	switch kind {
	case bodyForm:
		f, ok := in.scanForm(string(buf), inspect.WhereBody, o)
		return f, ok, nil
	case bodyJSON:
		var v any
		if json.Unmarshal(buf, &v) == nil {
			// Walk decoded strings so "\u0027 or 1=1" is seen as "' or 1=1".
			f, ok := walkJSON(v, func(s string) (inspect.Finding, bool) {
				return inspect.Check(s, inspect.WhereBody, o)
			})
			return f, ok, nil
		}
	}
	f, ok := inspect.Check(string(buf), inspect.WhereBody, o) // text, or unparseable JSON
	return f, ok, nil
}

type bodyType int

const (
	bodySkip bodyType = iota
	bodyForm
	bodyJSON
	bodyText
)

func bodyKind(mt string) bodyType {
	switch {
	case mt == "application/x-www-form-urlencoded":
		return bodyForm
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		return bodyJSON
	case strings.HasPrefix(mt, "text/") || mt == "application/xml" || strings.HasSuffix(mt, "+xml"):
		return bodyText
	}
	return bodySkip
}

// walkJSON visits every object key and string value in a decoded JSON value.
func walkJSON(v any, fn func(string) (inspect.Finding, bool)) (inspect.Finding, bool) {
	switch x := v.(type) {
	case string:
		return fn(x)
	case []any:
		for _, e := range x {
			if f, ok := walkJSON(e, fn); ok {
				return f, true
			}
		}
	case map[string]any:
		for k, e := range x {
			if f, ok := fn(k); ok {
				return f, true
			}
			if f, ok := walkJSON(e, fn); ok {
				return f, true
			}
		}
	}
	return inspect.Finding{}, false
}

// replayBody reads from the buffered-then-remaining stream but closes the
// original body.
type replayBody struct {
	io.Reader
	orig io.Closer
}

func (b *replayBody) Close() error { return b.orig.Close() }
