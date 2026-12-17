package observability

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
)

var serviceName atomic.Value // string

func init() { serviceName.Store("gateway") }

// ServiceName returns the name given to Setup (default "gateway").
func ServiceName() string { return serviceName.Load().(string) }

// Setup installs a JSON slog logger as the process default and returns it.
//
// Every line carries service=<service>. Lines logged with a context that holds
// IDs (see WithIDs) also carry session_id, trace_id and request_id.
// level is one of debug, info, warn, error (anything else means info).
func Setup(service, level string, w io.Writer) *slog.Logger {
	lv := new(slog.LevelVar)
	lv.Set(ParseLevel(level))

	h := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level:       lv,
		ReplaceAttr: redact,
	})
	l := slog.New(ctxHandler{h}).With("service", service)

	serviceName.Store(service)
	slog.SetDefault(l)
	return l
}

// ParseLevel maps a level name to a slog.Level; unknown names mean info.
func ParseLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// ctxHandler adds the correlation IDs found in the log call's context.
type ctxHandler struct{ slog.Handler }

func (h ctxHandler) Handle(ctx context.Context, r slog.Record) error {
	if ids, ok := IDsFrom(ctx); ok {
		r.AddAttrs(
			slog.String("session_id", ids.SessionID),
			slog.String("trace_id", ids.TraceID),
			slog.String("request_id", ids.RequestID),
		)
	}
	return h.Handler.Handle(ctx, r)
}

func (h ctxHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return ctxHandler{h.Handler.WithAttrs(attrs)}
}

func (h ctxHandler) WithGroup(name string) slog.Handler {
	return ctxHandler{h.Handler.WithGroup(name)}
}

// sensitiveKeys are attribute names whose values are never written to logs.
// This is a safety net: the code should not pass such values in the first place.
var sensitiveKeys = map[string]struct{}{
	"authorization": {}, "cookie": {}, "set-cookie": {},
	"password": {}, "passwd": {}, "secret": {}, "pin": {}, "otp": {},
	"token": {}, "access_token": {}, "refresh_token": {},
	"api_key": {}, "apikey": {}, "x-api-key": {},
	"card_number": {}, "cvv": {},
	"sqlconn": {}, "dsn": {},
}

func redact(_ []string, a slog.Attr) slog.Attr {
	if _, ok := sensitiveKeys[strings.ToLower(a.Key)]; ok && a.Value.Kind() != slog.KindGroup {
		return slog.String(a.Key, "[REDACTED]")
	}
	return a
}

// The helpers below are the one way to log from request-scoped code:
//
//	observability.Info(ctx, "deposit_posted", "journal_entry_id", id, "wallet_id", wid)
//
// Always pass the request's ctx so the IDs are attached. Log business IDs as
// attributes; never log request bodies, query values, tokens or personal data.

func Debug(ctx context.Context, msg string, args ...any) {
	slog.Default().Log(ctx, slog.LevelDebug, msg, args...)
}

func Info(ctx context.Context, msg string, args ...any) {
	slog.Default().Log(ctx, slog.LevelInfo, msg, args...)
}

func Warn(ctx context.Context, msg string, args ...any) {
	slog.Default().Log(ctx, slog.LevelWarn, msg, args...)
}

func Error(ctx context.Context, msg string, args ...any) {
	slog.Default().Log(ctx, slog.LevelError, msg, args...)
}

// Log logs at an explicit level.
func Log(ctx context.Context, level slog.Level, msg string, args ...any) {
	slog.Default().Log(ctx, level, msg, args...)
}
