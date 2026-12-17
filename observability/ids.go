// Package observability holds the tracing and logging building blocks for
// the gateway. It has no dependency on Beego's web layer or on any gateway
// package, so it is written to be extracted as-is into a shared Go module that
// every service imports (see the README for the proposed module layout).
//
// The IDs it carries (session, trace, request) are for LOGGING AND
// PROPAGATION ONLY. They must never be used for authentication,
// authorization, idempotency keys or database keys.
package observability

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
)

// Header names set by the API gateway and forwarded on outbound calls.
const (
	HeaderSessionID = "X-Session-Id"
	HeaderTraceID   = "X-Trace-Id"
	HeaderRequestID = "X-Request-Id"
)

const (
	minIDLen = 8
	maxIDLen = 64
)

// IDs are the correlation identifiers for one request.
type IDs struct {
	SessionID string // optional; empty when the caller did not send one
	TraceID   string // never empty
	RequestID string // never empty
}

// SanitizeID reports whether v is an acceptable ID: 8-64 characters, each one
// of [A-Za-z0-9_-]. Anything else (including whitespace, control characters
// and header-injection attempts) is rejected. The rejected value is never
// returned, so callers cannot accidentally log it.
func SanitizeID(v string) (string, bool) {
	if len(v) < minIDLen || len(v) > maxIDLen {
		return "", false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return "", false
		}
	}
	return v, true
}

// NewID returns a fresh random UUID (version 4) in text form, 36 characters.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Predictable IDs would be worse than failing: crypto/rand does not fail on supported platforms.
		panic("observability: no entropy for request ID")
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// NewIDs applies the gateway contract to raw values:
//   - invalid values are discarded;
//   - a missing/invalid request ID is generated;
//   - a missing/invalid trace ID falls back to the request ID;
//   - a missing/invalid session ID stays empty.
func NewIDs(session, trace, request string) IDs {
	var ids IDs
	ids.SessionID, _ = SanitizeID(session)

	rid, ok := SanitizeID(request)
	if !ok {
		rid = NewID()
	}
	tid, ok := SanitizeID(trace)
	if !ok {
		tid = rid
	}
	ids.RequestID, ids.TraceID = rid, tid
	return ids
}

// FromHeaders builds IDs from inbound request headers. It never fails:
// requests without the headers (health checks, direct calls) get generated IDs.
//
// A header is accepted only when it appears exactly once: repeated headers are
// ambiguous (which one would be forwarded?), so the whole value is discarded.
func FromHeaders(h http.Header) IDs {
	return NewIDs(single(h, HeaderSessionID), single(h, HeaderTraceID), single(h, HeaderRequestID))
}

func single(h http.Header, key string) string {
	v := h.Values(key)
	if len(v) != 1 {
		return ""
	}
	return v[0]
}

// SetResponseHeaders echoes the request and trace IDs to the caller.
func (ids IDs) SetResponseHeaders(h http.Header) {
	h.Set(HeaderRequestID, ids.RequestID)
	h.Set(HeaderTraceID, ids.TraceID)
}

type ctxKey struct{}

// WithIDs returns a context carrying ids.
func WithIDs(ctx context.Context, ids IDs) context.Context {
	return context.WithValue(ctx, ctxKey{}, ids)
}

// IDsFrom returns the IDs stored in ctx, if any.
func IDsFrom(ctx context.Context) (IDs, bool) {
	ids, ok := ctx.Value(ctxKey{}).(IDs)
	return ids, ok
}

// RequestIDFrom returns the request ID in ctx, or "" when there is none.
func RequestIDFrom(ctx context.Context) string {
	ids, _ := IDsFrom(ctx)
	return ids.RequestID
}

// IDsFromOrEmpty returns the IDs stored in ctx, or the zero value when none are.
// Convenient where a log or test only wants to read a field.
func IDsFromOrEmpty(ctx context.Context) IDs {
	ids, _ := IDsFrom(ctx)
	return ids
}

// Logger returns the default logger tagged with service and the IDs in ctx.
// Use it where a *slog.Logger is needed; the Info/Warn/Error helpers are
// otherwise simpler because they attach the IDs themselves.
func Logger(ctx context.Context, service string) *slog.Logger {
	ids := IDsFromOrEmpty(ctx)
	return slog.Default().With("service", service,
		"session_id", ids.SessionID, "trace_id", ids.TraceID, "request_id", ids.RequestID)
}
