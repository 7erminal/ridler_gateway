package middleware

import (
	"fmt"
	"net/http"
	"runtime"
	"strconv"
	"strings"

	"github.com/beego/beego/v2/server/web"
	"github.com/beego/beego/v2/server/web/context"

	"riddlers_gateway_service/observability"
)

// Recover replaces Beego's default panic handler (web.BConfig.RecoverFunc).
// It logs the panic with the request IDs and the call locations, then returns
// a generic 500 in the gateway error shape. Nothing about the panic reaches
// the client.
//
// The panic VALUE is not logged (only its Go type), and the stack is reduced
// to function:file:line locations: values and argument dumps can contain
// tokens or personal data.
//
// It must be used as the deferred function itself, because it calls recover().
func Recover(ctx *context.Context, _ *web.Config) {
	rv := recover()
	if rv == nil {
		return
	}
	if rv == web.ErrAbort { // controller called StopRun(); not an error
		return
	}
	if rv == http.ErrAbortHandler { // net/http's deliberate abort signal
		panic(rv)
	}

	reqCtx := ctx.Request.Context()
	ids, ok := observability.IDsFrom(reqCtx)
	if !ok { // neither AccessLog nor TraceFilter ran
		ids = observability.FromHeaders(ctx.Request.Header)
		reqCtx = observability.WithIDs(reqCtx, ids)
	}

	route, _ := ctx.Input.GetData("RouterPattern").(string)
	observability.Error(reqCtx, "panic_recovered",
		"method", ctx.Request.Method,
		"path", ctx.Request.URL.Path,
		"route", route,
		"panic_type", fmt.Sprintf("%T", rv),
		"stack", stackLocations(),
	)

	if ctx.ResponseWriter.Started {
		return // headers already sent; nothing more can be written
	}
	ids.SetResponseHeaders(ctx.ResponseWriter.Header())
	writeJSONError(ctx.ResponseWriter, http.StatusInternalServerError,
		"internal_error", "internal server error", ids.RequestID)
}

func stackLocations() []string {
	pcs := make([]uintptr, 32)
	n := runtime.Callers(3, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	var out []string
	for {
		f, more := frames.Next()
		if !strings.HasPrefix(f.Function, "runtime.") {
			out = append(out, f.Function+" "+f.File+":"+strconv.Itoa(f.Line))
		}
		if !more || len(out) >= 20 {
			break
		}
	}
	return out
}
