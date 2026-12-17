package tests

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
)

func newReq(method, path string, hdr map[string]string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = "203.0.113.9:5555"
	for k, v := range hdr {
		r.Header[http.CanonicalHeaderKey(k)] = []string{v}
	}
	return r
}

func serve(r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	return rec
}

func contextWithCancel(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithCancel(r.Context())
}

type httptestRec = httptest.ResponseRecorder

func jsonDecode(s string, v any) error { return json.Unmarshal([]byte(s), v) }

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
