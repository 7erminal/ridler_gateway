package middleware

import (
	"github.com/beego/beego/v2/server/web/context"

	"riddlers_gateway_service/observability"
)

// TraceFilter is a Beego BeforeRouter filter. It makes sure the request
// context carries validated session/trace/request IDs and that the response
// carries X-Request-Id and X-Trace-Id.
//
// If AccessLog already established the IDs (the normal case) they are reused.
// Otherwise (middleware not installed, direct use of Beego's handler) the
// filter reads and sanitizes the headers itself. Requests without the headers
// keep working: a request ID is generated and the trace ID falls back to it.
func TraceFilter(ctx *context.Context) {
	reqCtx := ctx.Request.Context()
	ids, ok := observability.IDsFrom(reqCtx)
	if !ok {
		ids = observability.FromHeaders(ctx.Request.Header)
		ctx.Request = ctx.Request.WithContext(observability.WithIDs(reqCtx, ids))
	}
	ids.SetResponseHeaders(ctx.ResponseWriter.Header())
}

// RouteFilter is a BeforeExec filter that records the matched route pattern
// so the access-log line can show "/v1/wallets/:id" instead of a raw path.
func RouteFilter(ctx *context.Context) {
	st := stateFrom(ctx.Request.Context())
	if st == nil {
		return
	}
	if pattern, ok := ctx.Input.GetData("RouterPattern").(string); ok {
		st.route = pattern
	}
}
