package tests

import (
	"io"
	"net/http"
	"riddlers_gateway_service/controllers"
	"riddlers_gateway_service/proxy"
	"strings"
	"testing"
	"time"
)

const (
	sess  = "sess-1234567890"
	trace = "trace-1234567890"
	reqID = "req-1234567890"
)

var ids = map[string]string{"X-Session-Id": sess, "X-Trace-Id": trace, "X-Request-Id": reqID}

func hasShape(t *testing.T, m map[string]any) {
	t.Helper()
	for _, k := range []string{"Success", "StatusMessage", "Result"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("response lacks %s: %v", k, m)
		}
	}
}

func TestSuccessEnvelopeAndHeaders(t *testing.T) {
	e := newEnv(t)
	rec := e.do("GET", "/v1/wallets/w1", "", authed(ids))
	if rec.Code != 200 {
		t.Fatalf("status %d %s", rec.Code, rec.Body)
	}
	m := decode(t, rec)
	hasShape(t, m)
	if m["Success"] != true || m["StatusMessage"] != "OK" {
		t.Fatalf("bad envelope %v", m)
	}
	if m["Result"].(map[string]any)["Id"] != "w1" {
		t.Fatalf("result not passed through %v", m)
	}
	if _, ok := m["StatusCode"]; ok {
		t.Fatal("wallet's StatusCode leaked into app response")
	}
	for _, h := range []string{"X-Request-Id", "X-Trace-Id"} {
		if n := len(rec.Header().Values(h)); n != 1 {
			t.Fatalf("%s present %d times", h, n)
		}
	}
	if rec.Header().Get("X-Request-Id") != reqID || rec.Header().Get("X-Trace-Id") != trace {
		t.Fatalf("ids not echoed: %v", rec.Header())
	}
}

func TestIDsForwardedAndOverwritten(t *testing.T) {
	e := newEnv(t)
	e.do("GET", "/v1/wallets", "", authed(ids))
	h := e.gotWallet.Header
	if h.Get("X-Session-Id") != sess || h.Get("X-Trace-Id") != trace || h.Get("X-Request-Id") != reqID {
		t.Fatalf("ids not forwarded: %v", h)
	}
	for _, k := range []string{"X-Session-Id", "X-Trace-Id", "X-Request-Id"} {
		if len(h.Values(k)) != 1 {
			t.Fatalf("%s duplicated upstream: %v", k, h.Values(k))
		}
	}
}

func TestInvalidIDsDiscarded(t *testing.T) {
	long := strings.Repeat("a", 65)
	cases := map[string]string{
		"too short": "abc",
		"too long":  long,
		"newline":   "good-id-123\nX-Evil: 1",
		"space":     "has space 123456",
		"unicode":   "ünicode-1234567",
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			rec := e.do("GET", "/v1/wallets", "", authed(map[string]string{
				"X-Session-Id": bad, "X-Trace-Id": bad, "X-Request-Id": bad}))
			rid := rec.Header().Get("X-Request-Id")
			if rid == "" || rid == bad || len(rid) != 36 {
				t.Fatalf("request id should be a fresh UUID, got %q", rid)
			}
			if rec.Header().Get("X-Trace-Id") != rid {
				t.Fatal("trace id should default to request id")
			}
			if e.gotWallet.Header.Get("X-Session-Id") != "" {
				t.Fatal("invalid session id forwarded")
			}
			if e.gotWallet.Header.Get("X-Request-Id") != rid {
				t.Fatal("upstream got a different request id")
			}
			if strings.Contains(e.logs.String(), "X-Evil") || (bad != "abc" && strings.Contains(e.logs.String(), bad)) {
				t.Fatalf("raw invalid value logged:\n%s", e.logs)
			}
		})
	}
}

func TestMissingIDsGenerated(t *testing.T) {
	e := newEnv(t)
	rec := e.do("GET", "/v1/wallets", "", authed(nil))
	rid := rec.Header().Get("X-Request-Id")
	if len(rid) != 36 || rec.Header().Get("X-Trace-Id") != rid {
		t.Fatalf("ids: %v", rec.Header())
	}
	if e.gotWallet.Header.Get("X-Session-Id") != "" {
		t.Fatal("session id invented")
	}
	a := e.oneAccess()
	if a["request_id"] != rid || a["session_id"] != "" {
		t.Fatalf("log ids wrong: %v", a)
	}
}

func TestDuplicateIDHeadersDiscarded(t *testing.T) {
	e := newEnv(t)
	req, _ := http.NewRequest("GET", "/v1/wallets", nil)
	_ = req
	rec := e.do("GET", "/v1/wallets", "", authed(nil))
	_ = rec
	// two values for one header: both must be dropped
	r := newReq("GET", "/v1/wallets", authed(nil))
	r.Header["X-Request-Id"] = []string{"req-aaaaaaaa1", "req-bbbbbbbb2"}
	out := serve(r)
	if got := out.Header().Get("X-Request-Id"); got == "req-aaaaaaaa1" || got == "req-bbbbbbbb2" {
		t.Fatalf("repeated header accepted: %s", got)
	}
}

func TestUpstreamIDHeadersNotCopiedToResponse(t *testing.T) {
	e := newEnv(t)
	e.walletH = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "from-upstream-1")
		w.Header().Add("X-Trace-Id", "from-upstream-2")
		w.Header().Set("Set-Cookie", "a=b")
		w.Header().Set("Server", "wallet")
		w.Header().Set("ETag", `"3"`)
		w.Header().Set("Idempotent-Replayed", "true")
		_, _ = io.WriteString(w, `{"StatusCode":200,"Result":null,"StatusMessage":"OK"}`)
	}
	rec := e.do("GET", "/v1/wallets", "", authed(ids))
	if v := rec.Header().Values("X-Request-Id"); len(v) != 1 || v[0] != reqID {
		t.Fatalf("X-Request-Id: %v", v)
	}
	if v := rec.Header().Values("X-Trace-Id"); len(v) != 1 || v[0] != trace {
		t.Fatalf("X-Trace-Id: %v", v)
	}
	if rec.Header().Get("Set-Cookie") != "" || rec.Header().Get("Server") != "" {
		t.Fatalf("upstream headers leaked: %v", rec.Header())
	}
	if rec.Header().Get("ETag") != `"3"` || rec.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatalf("allow-listed headers lost: %v", rec.Header())
	}
}

func TestInboundHeadersStrippedAndCustomerVerified(t *testing.T) {
	e := newEnv(t)
	e.do("POST", "/v1/wallets", `{"a":1}`, authed(map[string]string{
		"Content-Type":      "application/json",
		"Idempotency-Key":   "key-12345678",
		"If-Match":          "4",
		"X-Customer-Id":     "attacker",
		"X-Internal-Secret": "s",
		"X-Forwarded-For":   "1.2.3.4",
		"X-Real-Ip":         "1.2.3.4",
		"Cookie":            "sid=1",
	}))
	h := e.gotWallet.Header
	if h.Get("X-Customer-Id") != "7342911" || len(h.Values("X-Customer-Id")) != 1 {
		t.Fatalf("customer id must be the verified one: %v", h)
	}
	for _, k := range []string{"Authorization", "Cookie", "X-Internal-Secret", "X-Forwarded-For", "X-Real-Ip"} {
		if h.Get(k) != "" {
			t.Fatalf("%s forwarded: %v", k, h)
		}
	}
	if h.Get("Idempotency-Key") != "key-12345678" || h.Get("If-Match") != "4" || h.Get("Content-Type") != "application/json" {
		t.Fatalf("allow-listed headers lost: %v", h)
	}
	if e.gotBody != `{"a":1}` {
		t.Fatalf("body %q", e.gotBody)
	}
	if !strings.Contains(e.authBody, goodToken) {
		t.Fatal("auth service did not receive the token")
	}
}

func TestQueryAndPathForwarded(t *testing.T) {
	e := newEnv(t)
	e.do("GET", "/v1/wallets/w1/history?limit=5&cursor=abc", "", authed(nil))
	if e.gotWallet.URL.Path != "/v1/wallets/w1/history" || e.gotWallet.URL.RawQuery != "limit=5&cursor=abc" {
		t.Fatalf("got %s?%s", e.gotWallet.URL.Path, e.gotWallet.URL.RawQuery)
	}
}

func TestErrorTranslationAndPassThrough(t *testing.T) {
	e := newEnv(t)
	e.walletH = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(422)
		_, _ = io.WriteString(w, `{"StatusCode":422,"Result":null,"StatusMessage":"insufficient funds","ErrorCode":"insufficient_funds","RequestId":"upstream-rid"}`)
	}
	rec := e.do("POST", "/v1/wallets/w1/withdrawals", `{}`, authed(ids))
	if rec.Code != 422 {
		t.Fatalf("status %d", rec.Code)
	}
	m := decode(t, rec)
	hasShape(t, m)
	if m["Success"] != false || m["StatusMessage"] != "insufficient funds" || m["ErrorCode"] != "insufficient_funds" {
		t.Fatalf("%v", m)
	}
	if m["RequestId"] != reqID {
		t.Fatalf("RequestId should be the gateway's: %v", m["RequestId"])
	}
}

func TestNextCursorAndResultUntouched(t *testing.T) {
	e := newEnv(t)
	e.walletH = func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"StatusCode":200,"Result":[{"Amount":10050,"X":null}],"StatusMessage":"OK","NextCursor":"cur1"}`)
	}
	rec := e.do("GET", "/v1/wallets/w1/history", "", authed(nil))
	if !strings.Contains(rec.Body.String(), `"Result":[{"Amount":10050,"X":null}]`) {
		t.Fatalf("result altered: %s", rec.Body)
	}
	if decode(t, rec)["NextCursor"] != "cur1" {
		t.Fatal("cursor lost")
	}
}

func TestBadUpstreamBodies(t *testing.T) {
	for name, body := range map[string]string{"html": "<html>oops</html>", "empty": ""} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.walletH = func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(500)
				_, _ = io.WriteString(w, body)
			}
			rec := e.do("GET", "/v1/wallets", "", authed(nil))
			m := decode(t, rec)
			if rec.Code != 502 || m["ErrorCode"] != "upstream_bad_response" || m["Success"] != false {
				t.Fatalf("%d %v", rec.Code, m)
			}
			if strings.Contains(rec.Body.String(), "oops") {
				t.Fatal("upstream body leaked")
			}
			if rec.Header().Get("X-Request-Id") == "" {
				t.Fatal("no request id on error")
			}
		})
	}
}

func TestUpstream500Logged(t *testing.T) {
	e := newEnv(t)
	e.walletH = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = io.WriteString(w, `{"StatusCode":500,"Result":null,"StatusMessage":"internal","ErrorCode":"internal_error"}`)
	}
	rec := e.do("GET", "/v1/wallets", "", authed(ids))
	if rec.Code != 500 || decode(t, rec)["ErrorCode"] != "internal_error" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	a := e.oneAccess()
	if a["upstream_service"] != "wallet" || a["upstream_status"].(float64) != 500 || a["level"] != "ERROR" {
		t.Fatalf("%v", a)
	}
	if !strings.Contains(e.logs.String(), `"msg":"upstream_error_status"`) {
		t.Fatal("5xx not logged as warn")
	}
}

func TestUpstreamTimeout(t *testing.T) {
	e := newEnv(t)
	e.walletH = func(w http.ResponseWriter, r *http.Request) { time.Sleep(400 * time.Millisecond) }
	e.useGateway(e.wallet.URL, 100*time.Millisecond)
	rec := e.do("GET", "/v1/wallets", "", authed(ids))
	m := decode(t, rec)
	if rec.Code != 504 || m["ErrorCode"] != "upstream_timeout" || m["Success"] != false {
		t.Fatalf("%d %v", rec.Code, m)
	}
	if rec.Header().Get("X-Request-Id") != reqID || len(rec.Header().Values("X-Trace-Id")) != 1 {
		t.Fatalf("headers %v", rec.Header())
	}
	a := e.oneAccess()
	if a["upstream_error"] != "timeout" || a["upstream_service"] != "wallet" || a["attempt"].(float64) != 1 {
		t.Fatalf("%v", a)
	}
	if !strings.Contains(e.logs.String(), `"error_type":"timeout"`) {
		t.Fatal("timeout not logged with error_type")
	}
}

func TestUpstreamConnectionRefused(t *testing.T) {
	e := newEnv(t)
	dead := e.wallet.URL
	e.wallet.Close()
	e.useGateway(dead, time.Second)
	rec := e.do("GET", "/v1/wallets/w1?token=SECRETQ", "", authed(ids))
	m := decode(t, rec)
	if rec.Code != 502 || m["ErrorCode"] != "upstream_unavailable" {
		t.Fatalf("%d %v", rec.Code, m)
	}
	a := e.oneAccess()
	if a["upstream_error"] != "connection_refused" {
		t.Fatalf("%v", a)
	}
	if strings.Contains(e.logs.String(), "SECRETQ") {
		t.Fatalf("URL/query leaked in logs:\n%s", e.logs)
	}
}

func TestPanicRecovered(t *testing.T) {
	e := newEnv(t)
	rec := e.do("GET", "/test/panic", "", ids)
	m := decode(t, rec)
	if rec.Code != 500 || m["ErrorCode"] != "internal_error" || m["Success"] != false {
		t.Fatalf("%d %v", rec.Code, m)
	}
	if rec.Header().Get("X-Request-Id") != reqID || len(rec.Header().Values("X-Request-Id")) != 1 {
		t.Fatalf("headers %v", rec.Header())
	}
	if strings.Contains(rec.Body.String(), "secret-panic") || strings.Contains(rec.Body.String(), "goroutine") {
		t.Fatal("panic details leaked to client")
	}
	if !strings.Contains(e.logs.String(), `"msg":"panic_recovered"`) {
		t.Fatal("panic not logged")
	}
	if strings.Contains(e.logs.String(), "secret-panic-value-xyz") {
		t.Fatal("panic value logged")
	}
	a := e.oneAccess()
	if a["status"].(float64) != 500 || a["request_id"] != reqID {
		t.Fatalf("%v", a)
	}
}

func TestAuthOutcomes(t *testing.T) {
	cases := []struct {
		name   string
		hdr    map[string]string
		auth   http.HandlerFunc
		status int
		code   string
	}{
		{"missing", nil, nil, 401, "unauthenticated"},
		{"not bearer", map[string]string{"Authorization": "Basic abc"}, nil, 401, "unauthenticated"},
		{"invalid token", authed(nil), func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"StatusCode":605,"Result":null,"StatusDesc":"Invalid token"}`)
		}, 401, "invalid_token"},
		{"auth error code", authed(nil), func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"StatusCode":703,"StatusDesc":"Error validating token"}`)
		}, 401, "invalid_token"},
		{"non-200 code with result", authed(nil), func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"StatusCode":605,"Result":{"CustomerId":"7342911"}}`)
		}, 401, "invalid_token"},
		{"empty customer", authed(nil), authOK(""), 401, "invalid_token"},
		{"bad customer id", authed(nil), authOK("bad id!"), 401, "invalid_token"},
		{"customer number instead of id", authed(nil), authOK("CUST000012"), 401, "invalid_token"},
		{"auth 500", authed(nil), func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }, 502, "auth_bad_response"},
		{"auth garbage", authed(nil), func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "nope") }, 502, "auth_bad_response"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			if c.auth != nil {
				e.authH = c.auth
			}
			h := map[string]string{"X-Request-Id": reqID}
			for k, v := range c.hdr {
				h[k] = v
			}
			rec := e.do("GET", "/v1/wallets", "", h)
			m := decode(t, rec)
			hasShape(t, m)
			if rec.Code != c.status || m["ErrorCode"] != c.code || m["Success"] != false {
				t.Fatalf("%d %v", rec.Code, m)
			}
			if e.walletN != 0 {
				t.Fatal("wallet called without authentication")
			}
			if rec.Header().Get("X-Request-Id") != reqID {
				t.Fatalf("headers %v", rec.Header())
			}
			e.oneAccess()
		})
	}
}

func TestAuthServiceDown(t *testing.T) {
	e := newEnv(t)
	e.auth.Close()
	rec := e.do("GET", "/v1/wallets", "", authed(ids))
	if rec.Code != 503 || decode(t, rec)["ErrorCode"] != "auth_unavailable" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if e.walletN != 0 {
		t.Fatal("wallet called")
	}
	e.oneAccess()
}

func TestPathAndMethodChecks(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/v1/wallets/../x", "/v1/wallets/%2e%2e/x", "/v1/wallets//x", "/v1/wallets/a%5Cb", "/v1/wallets/./x", "/v1/other", "/nope"} {
		rec := e.do("GET", p, "", authed(nil))
		if rec.Code != 404 {
			t.Errorf("%s -> %d", p, rec.Code)
		}
		hasShape(t, decode(t, rec))
	}
	if e.walletN != 0 {
		t.Fatal("bad paths reached the wallet")
	}
	for _, m := range []string{"OPTIONS", "TRACE", "HEAD"} {
		rec := e.do(m, "/v1/wallets", "", authed(nil))
		if rec.Code == 200 || e.walletN != 0 {
			t.Errorf("%s -> %d", m, rec.Code)
		}
	}
	for _, m := range []string{"PUT", "PATCH", "DELETE"} {
		if rec := e.do(m, "/v1/wallets/w1", "{}", authed(nil)); rec.Code != 200 {
			t.Errorf("%s -> %d", m, rec.Code)
		}
	}
}

func TestBodyTooLarge(t *testing.T) {
	e := newEnv(t)
	rec := e.do("POST", "/v1/wallets", strings.Repeat("x", 2000), authed(ids))
	if rec.Code != 413 || decode(t, rec)["ErrorCode"] != "payload_too_large" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if e.walletN != 0 {
		t.Fatal("reached wallet")
	}
}

func TestAccessLogOncePerRequestWithFields(t *testing.T) {
	e := newEnv(t)
	e.do("GET", "/v1/wallets/w1?secret=Q1", "", authed(map[string]string{
		"X-Session-Id": sess, "X-Trace-Id": trace, "X-Request-Id": reqID,
		"User-Agent": "Flutter/1.0\r\nevil"}))
	a := e.oneAccess()
	for _, k := range []string{"service", "session_id", "trace_id", "request_id", "method", "path", "route", "status",
		"duration_ms", "bytes", "remote_ip", "user_agent", "upstream_service", "upstream_status", "upstream_duration_ms", "attempt"} {
		if _, ok := a[k]; !ok {
			t.Errorf("access log lacks %s: %v", k, a)
		}
	}
	if a["service"] != "gateway" || a["session_id"] != sess || a["trace_id"] != trace || a["request_id"] != reqID {
		t.Fatalf("%v", a)
	}
	if a["remote_ip"] != "203.0.113.9" || a["route"] != "/v1/wallets/*" || a["path"] != "/v1/wallets/w1" {
		t.Fatalf("%v", a)
	}
}

func TestEarlyResponsesStillLogged(t *testing.T) {
	e := newEnv(t)
	e.do("GET", "/nope", "", nil)
	e.do("GET", "/v1/wallets", "", nil) // 401
	if n := len(e.accessLines()); n != 2 {
		t.Fatalf("want 2 lines, got %d", n)
	}
}

func TestNoSensitiveDataInLogs(t *testing.T) {
	e := newEnv(t)
	e.walletH = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = io.WriteString(w, `{"StatusCode":500,"Result":{"Card":"4111-SECRETRESULT"},"StatusMessage":"x","ErrorCode":"internal_error"}`)
	}
	e.do("POST", "/v1/wallets?pin=QUERYSECRET", `{"password":"BODYSECRET"}`, authed(map[string]string{
		"Cookie": "COOKIESECRET", "Idempotency-Key": "key-12345678"}))
	e.authH = func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"StatusCode":605}`)
	}
	e.do("GET", "/v1/wallets", "", authed(nil))
	logs := e.logs.String()
	for _, s := range []string{goodToken, "SECRET", "Bearer", "7342911", "QUERYSECRET", "BODYSECRET", "COOKIESECRET", "key-12345678"} {
		if strings.Contains(logs, s) {
			t.Errorf("logs contain %q:\n%s", s, logs)
		}
	}
}

func TestHealth(t *testing.T) {
	e := newEnv(t)
	rec := e.do("GET", "/health", "", nil)
	m := decode(t, rec)
	hasShape(t, m)
	if rec.Code != 200 || m["Success"] != true || e.walletN != 0 {
		t.Fatalf("%d %v", rec.Code, m)
	}
}

func TestClientCancelDoesNotHang(t *testing.T) {
	e := newEnv(t)
	e.walletH = func(w http.ResponseWriter, r *http.Request) { time.Sleep(300 * time.Millisecond) }
	r := newReq("GET", "/v1/wallets", authed(ids))
	ctx, cancel := contextWithCancel(r)
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	rec := serve(r.WithContext(ctx))
	if rec.Code != 499 {
		t.Fatalf("status %d", rec.Code)
	}
	a := e.oneAccess()
	if a["status"].(float64) != 499 {
		t.Fatalf("%v", a)
	}
}

// ---- auth cache ----

func (e *env) useCache(ttl time.Duration) {
	g, err := proxy.New(proxy.Config{
		Upstreams:    []proxy.Upstream{{Name: "wallet", BaseURL: e.wallet.URL, Timeout: 2 * time.Second}},
		Routes:       routes,
		AuthURL:      e.auth.URL,
		AuthTimeout:  time.Second,
		CustomerURL:  e.cust.URL,
		AuthCacheTTL: ttl,
		AuthCacheMax: 2,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	controllers.SetGateway(g)
}

func (e *env) countAuth() *int {
	n := 0
	inner := e.authH
	e.authH = func(w http.ResponseWriter, r *http.Request) { n++; inner(w, r) }
	return &n
}

func TestAuthCacheHitSkipsAuthService(t *testing.T) {
	e := newEnv(t)
	n := e.countAuth()
	e.useCache(time.Minute)
	for i := 0; i < 3; i++ {
		rec := e.do("GET", "/v1/wallets", "", authed(nil))
		if rec.Code != 200 {
			t.Fatalf("%d", rec.Code)
		}
		if e.gotWallet.Header.Get("X-Customer-Id") != "7342911" {
			t.Fatal("customer id lost on cache hit")
		}
	}
	if *n != 1 {
		t.Fatalf("auth called %d times, want 1", *n)
	}
}

func TestAuthCacheExpires(t *testing.T) {
	e := newEnv(t)
	n := e.countAuth()
	e.useCache(80 * time.Millisecond)
	e.do("GET", "/v1/wallets", "", authed(nil))
	time.Sleep(150 * time.Millisecond)
	e.do("GET", "/v1/wallets", "", authed(nil))
	if *n != 2 {
		t.Fatalf("auth called %d times, want 2", *n)
	}
}

func TestAuthCacheNeverCachesFailures(t *testing.T) {
	e := newEnv(t)
	e.authH = func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"StatusCode":605,"Result":null}`)
	}
	n := e.countAuth()
	e.useCache(time.Minute)
	for i := 0; i < 2; i++ {
		if rec := e.do("GET", "/v1/wallets", "", authed(nil)); rec.Code != 401 {
			t.Fatalf("%d", rec.Code)
		}
	}
	if *n != 2 {
		t.Fatalf("failure cached: auth called %d times", *n)
	}
	// once the token becomes valid it is accepted immediately
	e.authH = authOK("7342911")
	if rec := e.do("GET", "/v1/wallets", "", authed(nil)); rec.Code != 200 {
		t.Fatalf("%d", rec.Code)
	}
}

func TestAuthCacheKeyedPerToken(t *testing.T) {
	e := newEnv(t)
	e.authH = func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(e.authBody, "tokA") {
			authOK("7342001")(w, r)
		} else {
			authOK("7342002")(w, r)
		}
	}
	e.useCache(time.Minute)
	e.do("GET", "/v1/wallets", "", map[string]string{"Authorization": "Bearer tokA"})
	e.do("GET", "/v1/wallets", "", map[string]string{"Authorization": "Bearer tokB"})
	e.do("GET", "/v1/wallets", "", map[string]string{"Authorization": "Bearer tokA"})
	if e.gotWallet.Header.Get("X-Customer-Id") != "7342001" {
		t.Fatalf("cache mixed up customers: %v", e.gotWallet.Header)
	}
	e.do("GET", "/v1/wallets", "", map[string]string{"Authorization": "Bearer tokB"})
	if e.gotWallet.Header.Get("X-Customer-Id") != "7342002" {
		t.Fatalf("cache mixed up customers: %v", e.gotWallet.Header)
	}
}

func TestAuthCacheBoundedAndDisabled(t *testing.T) {
	e := newEnv(t)
	n := e.countAuth()
	e.useCache(time.Minute) // max 2 entries
	for _, tok := range []string{"t1", "t2", "t3", "t4"} {
		e.do("GET", "/v1/wallets", "", map[string]string{"Authorization": "Bearer " + tok})
	}
	if *n != 4 {
		t.Fatalf("auth called %d", *n)
	}
	e.useCache(0) // disabled
	*n = 0
	e.do("GET", "/v1/wallets", "", authed(nil))
	e.do("GET", "/v1/wallets", "", authed(nil))
	if *n != 2 {
		t.Fatalf("disabled cache still caching: %d", *n)
	}
}

func TestAuthCacheNoTokenInLogs(t *testing.T) {
	e := newEnv(t)
	e.useCache(time.Minute)
	e.do("GET", "/v1/wallets", "", authed(nil))
	e.do("GET", "/v1/wallets", "", authed(nil))
	if strings.Contains(e.logs.String(), "SECRET") || strings.Contains(e.logs.String(), "7342911") {
		t.Fatalf("sensitive data in logs:\n%s", e.logs)
	}
}
