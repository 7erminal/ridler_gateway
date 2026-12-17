package tests

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	beego "github.com/beego/beego/v2/server/web"

	"riddlers_gateway_service/controllers"
	"riddlers_gateway_service/middleware"
	"riddlers_gateway_service/observability"
	"riddlers_gateway_service/proxy"
	"riddlers_gateway_service/routers"
)

type panicController struct{ beego.Controller }

func (c *panicController) Get() { panic("secret-panic-value-xyz") }

var routes = []proxy.Route{
	{Prefix: "/v1/wallets", Upstream: "wallet", Authenticated: true},
	{Prefix: "/v1/invitations", Upstream: "wallet", Authenticated: true},
	{Prefix: "/v1/funding-sources", Upstream: "wallet", Authenticated: true},
}

var handler http.Handler

func TestMain(m *testing.M) {
	middleware.Register()
	routers.Init(routes)
	beego.Router("/test/panic", &panicController{})
	handler = middleware.AccessLog(beego.BeeApp.Handlers)
	m.Run()
}

// syncBuf is a goroutine-safe log sink.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// env is one test's world: fake wallet + auth, a gateway, and a log buffer.
type env struct {
	t      *testing.T
	wallet *httptest.Server
	auth   *httptest.Server
	cust   *httptest.Server
	logs   *syncBuf

	walletH http.HandlerFunc
	authH   http.HandlerFunc
	custH   http.HandlerFunc

	custReqs []recorded // every request the customer fake saw
	authReqs []recorded // every request the auth fake saw

	gotWallet *http.Request // last request seen by the wallet
	gotBody   string
	walletN   int
	authBody  string
}

type recorded struct {
	Method, Path, ContentType, Body string
}

const goodToken = "tok.en.value-SECRET"

func authOK(customer string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"StatusCode":200,"Result":{"CustomerId":"`+customer+`","Username":"x"},"StatusDesc":"Token is valid"}`)
	}
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, logs: &syncBuf{}}
	observability.Setup("gateway", "debug", e.logs)
	e.authH = authOK("7342911")
	e.walletH = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"StatusCode":200,"Result":{"Id":"w1"},"StatusMessage":"OK"}`)
	}
	e.custH = func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }
	e.auth = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.authBody = string(b)
		e.authReqs = append(e.authReqs, recorded{r.Method, r.URL.Path, r.Header.Get("Content-Type"), string(b)})
		e.authH(w, r)
	}))
	e.cust = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.custReqs = append(e.custReqs, recorded{r.Method, r.URL.Path, r.Header.Get("Content-Type"), string(b)})
		e.custH(w, r)
	}))
	e.wallet = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.gotBody = string(b)
		e.gotWallet = r.Clone(r.Context())
		e.walletN++
		e.walletH(w, r)
	}))
	t.Cleanup(func() { e.wallet.Close(); e.auth.Close(); e.cust.Close() })
	e.useGateway(e.wallet.URL, 2*time.Second)
	return e
}

func (e *env) useGateway(walletURL string, walletTimeout time.Duration) {
	e.useAccountConfig(walletURL, walletTimeout, proxy.AccountConfig{}, 0)
}

func (e *env) useAccountConfig(walletURL string, walletTimeout time.Duration, acct proxy.AccountConfig, cacheTTL time.Duration) {
	g, err := proxy.New(proxy.Config{
		Account:         acct,
		AuthCacheTTL:    cacheTTL,
		Upstreams:       []proxy.Upstream{{Name: "wallet", BaseURL: walletURL, Timeout: walletTimeout}},
		Routes:          routes,
		AuthURL:         e.auth.URL,
		AuthTimeout:     time.Second,
		CustomerURL:     e.cust.URL,
		MaxRequestBytes: 1024,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	controllers.SetGateway(g)
}

// do sends a request through the full stack (AccessLog -> Beego -> proxy).
func (e *env) do(method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "203.0.113.9:5555"
	for k, v := range hdr {
		req.Header[http.CanonicalHeaderKey(k)] = []string{v}
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func authed(extra map[string]string) map[string]string {
	h := map[string]string{"Authorization": "Bearer " + goodToken}
	for k, v := range extra {
		h[k] = v
	}
	return h
}

// accessLines returns every http_request log line.
func (e *env) accessLines() []map[string]any {
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(e.logs.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["msg"] == "http_request" {
			out = append(out, m)
		}
	}
	return out
}

func (e *env) oneAccess() map[string]any {
	e.t.Helper()
	a := e.accessLines()
	if len(a) != 1 {
		e.t.Fatalf("want exactly 1 access log line, got %d\n%s", len(a), e.logs.String())
	}
	return a[0]
}

func decode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("body is not JSON: %q", rec.Body.String())
	}
	return m
}
