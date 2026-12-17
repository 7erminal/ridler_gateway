package middleware

import (
	"bufio"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"

	"riddlers_gateway_service/observability"
)

// AccessLog is the outermost HTTP middleware. It:
//   - establishes the request IDs (validated from the app's headers, or
//     generated) before Beego sees the request, so even 404s, 405s and static
//     files have them;
//   - sets X-Request-Id / X-Trace-Id on the response, once;
//   - writes exactly ONE access-log line per request, in a deferred call, so
//     it also runs for panics, upstream timeouts, connection errors and
//     responses written before routing.
//
// The line contains method, path (never query values), route pattern, status,
// durations, bytes, remote IP, user agent and, for proxied requests, the
// upstream name/status/duration/attempt count. Nothing from other headers,
// cookies or bodies is logged.
func AccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		ids := observability.FromHeaders(r.Header)
		st := &requestState{}
		ctx := withState(observability.WithIDs(r.Context(), ids), st)
		r = r.WithContext(ctx)
		ids.SetResponseHeaders(w.Header())

		rec := &statusRecorder{ResponseWriter: w}
		defer func() {
			rv := recover()

			status := rec.status
			if status == 0 {
				status = http.StatusOK
				if rv != nil {
					status = http.StatusInternalServerError
				}
			}
			level := slog.LevelInfo
			switch {
			case status >= 500:
				level = slog.LevelError
			case status >= 400:
				level = slog.LevelWarn
			}
			route := st.route
			if route == "" {
				route = "unmatched"
			}
			attrs := []any{
				"method", r.Method,
				"path", r.URL.Path,
				"route", route,
				"status", status,
				"duration_ms", ms(time.Since(start)),
				"bytes", rec.bytes,
				"remote_ip", remoteIP(r),
				"user_agent", cleanUA(r.UserAgent()),
			}
			if st.upstream != "" {
				attrs = append(attrs,
					"upstream_service", st.upstream,
					"upstream_status", st.upstreamStatus,
					"upstream_duration_ms", ms(st.upstreamDuration),
					"attempt", 1, // no retries: every upstream call is a first attempt
					"upstream_calls", st.calls,
				)
				if st.upstreamError != "" {
					attrs = append(attrs, "upstream_error", st.upstreamError)
				}
			}
			observability.Log(ctx, level, "http_request", attrs...)

			if rv != nil {
				panic(rv) // not recovered by Beego (e.g. http.ErrAbortHandler): let net/http handle it
			}
		}()

		next.ServeHTTP(rec, r)
	})
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// remoteIP is the TCP peer address. X-Forwarded-For is deliberately ignored:
// it is client-controlled unless a trusted proxy is configured.
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// cleanUA bounds the user agent and drops control characters so a hostile
// value cannot bloat or spoof log output.
func cleanUA(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// statusRecorder captures the status code and number of bytes written.
type statusRecorder struct {
	http.ResponseWriter
	status      int
	bytes       int64
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.status = code
		r.wroteHeader = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if !r.wroteHeader {
		r.status = http.StatusOK
		r.wroteHeader = true
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return h.Hijack()
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// ClientIP is the TCP peer address of the request (X-Forwarded-For is ignored
// because any client can forge it). Used for throttling and the access log.
func ClientIP(r *http.Request) string { return remoteIP(r) }
