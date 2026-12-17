// Package middleware wires request tracing, access logging and panic recovery
// into Beego. Call Register once at startup and wrap the server with
// AccessLog (see main.go).
package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"riddlers_gateway_service/structs/responses"
)

type stateKey struct{}

// requestState is shared between the outer AccessLog middleware, the Beego
// filters and the proxy code running inside it. One request is handled by one
// goroutine from start to finish, so no locking is needed.
type requestState struct {
	route string // matched route pattern, e.g. "/v1/wallets/*"

	upstream         string        // logical upstream name, e.g. "wallet"
	upstreamStatus   int           // HTTP status the upstream answered with (0 = none)
	upstreamDuration time.Duration // time spent waiting for the upstream (all calls)
	upstreamError    string        // error class when the call failed (timeout, connection_refused...)
	calls            int           // number of upstream calls made for this request
}

func withState(ctx context.Context, st *requestState) context.Context {
	return context.WithValue(ctx, stateKey{}, st)
}

func stateFrom(ctx context.Context) *requestState {
	st, _ := ctx.Value(stateKey{}).(*requestState)
	return st
}

// RecordUpstream stores what happened on an upstream call so the access-log
// line can report it. Call it once per upstream call; durations add up and the
// call counter increments. Safe to call when no AccessLog is installed.
func RecordUpstream(ctx context.Context, name string, status int, d time.Duration, errClass string) {
	st := stateFrom(ctx)
	if st == nil {
		return
	}
	st.upstream = name
	st.upstreamStatus = status
	st.upstreamDuration += d
	st.upstreamError = errClass
	st.calls++
}

// writeJSONError writes the gateway error body without going through a
// controller (panics, and Beego-generated 404/405 responses).
func writeJSONError(w http.ResponseWriter, status int, code, message, requestID string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(responses.NewErrorEnvelope(code, message, requestID))
}
