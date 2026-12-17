package observability

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"
)

// NewHTTPClient returns an HTTP client for calling other services. Requests
// built with http.NewRequestWithContext(ctx, ...) automatically forward the
// SAME X-Request-Id, X-Trace-Id and X-Session-Id the current request arrived
// with. It never generates new request IDs.
//
// Always build outbound requests from the incoming request's context:
//
//	req, _ := http.NewRequestWithContext(c.ctx(), http.MethodGet, url, nil)
//	resp, err := client.Do(req)
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: &propagatingTransport{base: http.DefaultTransport},
	}
}

// WrapTransport adds ID propagation and outbound debug logging to an existing
// RoundTripper (for example one that already has custom TLS or pooling).
func WrapTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &propagatingTransport{base: base}
}

type propagatingTransport struct{ base http.RoundTripper }

func (t *propagatingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	out := req
	if ids, ok := IDsFrom(ctx); ok {
		// A RoundTripper must not modify the caller's request.
		out = req.Clone(ctx)
		out.Header.Set(HeaderRequestID, ids.RequestID)
		out.Header.Set(HeaderTraceID, ids.TraceID)
		if ids.SessionID != "" {
			out.Header.Set(HeaderSessionID, ids.SessionID)
		}
	}

	start := time.Now()
	resp, err := t.base.RoundTrip(out)
	elapsed := float64(time.Since(start).Microseconds()) / 1000

	// Host and path only: never the query string, headers or bodies.
	if err != nil {
		Warn(ctx, "outbound_request_failed",
			"method", req.Method, "host", req.URL.Host, "path", SafePath(req.URL.Path),
			"duration_ms", elapsed, "error_type", ErrorType(err))
		return nil, err
	}
	Debug(ctx, "outbound_request",
		"method", req.Method, "host", req.URL.Host, "path", SafePath(req.URL.Path),
		"status", resp.StatusCode, "duration_ms", elapsed)
	return resp, nil
}

// ErrorType classifies an outbound-call error without exposing its text.
// Go's error strings embed the full URL (including query values), so they must
// not be logged; the class is what an operator needs.
func ErrorType(err error) string {
	var (
		netErr net.Error
		dnsErr *net.DNSError
		opErr  *net.OpError
	)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.As(err, &dnsErr):
		return "dns"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return "connection_reset"
	case errors.As(err, &opErr):
		return "network"
	default:
		return "other"
	}
}

// SafePath keeps the shape of a URL path and hides identifiers: every segment
// that contains a digit (customer IDs, phone numbers, UUIDs, tokens) becomes
// ":id". "v1", "v2"... are kept. Outbound paths are logged this way because
// they can carry personal data (for example /v1/customers/phone-number/<phone>).
func SafePath(p string) string {
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if seg == "" || isVersion(seg) {
			continue
		}
		for j := 0; j < len(seg); j++ {
			if seg[j] >= '0' && seg[j] <= '9' {
				segs[i] = ":id"
				break
			}
		}
	}
	return strings.Join(segs, "/")
}

func isVersion(s string) bool {
	if len(s) < 2 || s[0] != 'v' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
