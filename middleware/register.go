package middleware

import (
	"net/http"
	"sync"

	"github.com/beego/beego/v2/server/web"

	"riddlers_gateway_service/observability"
)

var registerOnce sync.Once

// Register installs the Beego-side pieces. Call it once at startup, after
// observability.Setup and before web.Run*. Pair it with
// web.RunWithMiddleWares("", middleware.AccessLog).
//
//   - BeforeRouter filter: IDs into the request context, response headers
//   - BeforeExec filter:   matched route pattern for the access log
//   - Recover:             panic logging + JSON 500
//   - 404/405 handlers:    JSON bodies in the gateway error shape
//   - Beego's own access log is disabled (AccessLog replaces it) and its
//     logger is bridged into slog.
func Register() {
	registerOnce.Do(func() {
		observability.BridgeBeegoLogs()

		web.BConfig.Log.AccessLogs = false
		web.BConfig.RecoverPanic = true
		web.BConfig.CopyRequestBody = true // controllers read Ctx.Input.RequestBody
		web.BConfig.RecoverFunc = Recover

		web.InsertFilter("*", web.BeforeRouter, TraceFilter)
		web.InsertFilter("*", web.BeforeExec, RouteFilter)

		web.ErrorHandler("404", func(w http.ResponseWriter, r *http.Request) {
			writeJSONError(w, http.StatusNotFound, "not_found", "resource not found",
				requestIDFor(w, r))
		})
		web.ErrorHandler("405", func(w http.ResponseWriter, r *http.Request) {
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed",
				requestIDFor(w, r))
		})
	})
}

// requestIDFor prefers the ID in the request context, then the one already on
// the response, and only then generates one, so the body always matches the
// X-Request-Id header the client receives.
func requestIDFor(w http.ResponseWriter, r *http.Request) string {
	if id := observability.RequestIDFrom(r.Context()); id != "" {
		return id
	}
	if id := w.Header().Get(observability.HeaderRequestID); id != "" {
		return id
	}
	ids := observability.FromHeaders(r.Header)
	ids.SetResponseHeaders(w.Header())
	return ids.RequestID
}
