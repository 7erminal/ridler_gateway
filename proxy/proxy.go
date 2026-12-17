// Package proxy is the gateway's routing and upstream-calling logic. It knows
// nothing about Beego: it takes plain values in and returns plain values out,
// so it can be tested against httptest servers.
//
// Flow for one request:
//
//	Match (path -> route/upstream) -> Authenticate (bearer token -> customer ID,
//	via the authentication service) -> Forward (call the upstream with the
//	verified customer ID and the request's trace IDs) -> translate the
//	upstream's answer into the app's Success/StatusMessage/Result envelope.
//
// There are NO retries: each request makes exactly one upstream call.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"riddlers_gateway_service/observability"
	"riddlers_gateway_service/structs/responses"
)

// HeaderCustomerID is how the gateway tells upstreams who the caller is. The
// gateway is the ONLY thing allowed to set it: any value the app sends is
// dropped, and the value forwarded is the one verified by the auth service.
const HeaderCustomerID = "X-Customer-Id"

// Names of the built-in upstreams (the wallet is configured by the caller).
const (
	UpstreamAuth     = "auth"
	UpstreamCustomer = "customer"
)

// Upstream is a backend service the gateway can call.
type Upstream struct {
	Name    string        // used in logs, e.g. "wallet"
	BaseURL string        // e.g. "http://127.0.0.1:8081" (no path, no query)
	Timeout time.Duration // total time allowed for one call
}

// Route sends every path under Prefix to an upstream.
type Route struct {
	Prefix        string // "/v1/wallets" matches "/v1/wallets" and "/v1/wallets/..."
	Upstream      string // Upstream.Name
	Authenticated bool   // require a valid customer bearer token
}

// Config is everything the gateway needs. Build it from conf/app.conf.
type Config struct {
	Upstreams []Upstream
	Routes    []Route

	AuthURL     string        // authentication service base URL
	AuthTimeout time.Duration // time allowed for one auth call

	CustomerURL     string        // customer management service base URL ("" = account features off)
	CustomerTimeout time.Duration // time allowed for one customer-service call

	Account AccountConfig // sign-up defaults and login throttling

	// AuthCacheTTL is how long a successful token check is remembered.
	// 0 disables the cache (every request calls the auth service).
	AuthCacheTTL time.Duration
	AuthCacheMax int // max remembered tokens (default 10000)

	MaxRequestBytes  int64 // larger request bodies are refused with 413
	MaxResponseBytes int64 // larger upstream responses are treated as bad responses
}

// Failure is an error the gateway itself produces (as opposed to one an
// upstream returned, which is passed through).
type Failure struct {
	Status     int
	Code       string
	Message    string
	RetryAfter int // seconds; sets the Retry-After header when > 0
}

func (f *Failure) Error() string { return f.Code }

var (
	errUnauthenticated = &Failure{Status: http.StatusUnauthorized, Code: "unauthenticated", Message: "authentication required"}
	errInvalidToken    = &Failure{Status: http.StatusUnauthorized, Code: "invalid_token", Message: "invalid or expired token"}
	errNotFound        = &Failure{Status: http.StatusNotFound, Code: "not_found", Message: "resource not found"}
	errMethod          = &Failure{Status: http.StatusMethodNotAllowed, Code: "method_not_allowed", Message: "method not allowed"}
	errTooLarge        = &Failure{Status: http.StatusRequestEntityTooLarge, Code: "payload_too_large", Message: "request body is too large"}
	errQueryTooLong    = &Failure{Status: http.StatusRequestURITooLong, Code: "uri_too_long", Message: "request URL is too long"}
)

// Gateway holds the validated configuration and the shared HTTP client.
type Gateway struct {
	cfg       Config
	upstreams map[string]*parsedUpstream
	client    *http.Client
	authCache *authCache
	limiter   *limiter
}

type parsedUpstream struct {
	Upstream
	base *url.URL
}

// New validates cfg and builds a Gateway.
func New(cfg Config) (*Gateway, error) {
	if cfg.MaxRequestBytes <= 0 {
		cfg.MaxRequestBytes = 128 << 10
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = 4 << 20
	}
	if cfg.AuthTimeout <= 0 {
		cfg.AuthTimeout = 5 * time.Second
	}
	g := &Gateway{cfg: cfg, upstreams: map[string]*parsedUpstream{},
		authCache: newAuthCache(cfg.AuthCacheTTL, cfg.AuthCacheMax)}

	if _, err := parseBase(cfg.AuthURL); err != nil {
		return nil, fmt.Errorf("auth service URL: %w", err)
	}
	cfg.Upstreams = append(append([]Upstream(nil), cfg.Upstreams...),
		Upstream{Name: UpstreamAuth, BaseURL: cfg.AuthURL, Timeout: cfg.AuthTimeout})
	if cfg.CustomerURL != "" {
		if cfg.CustomerTimeout <= 0 {
			cfg.CustomerTimeout = 10 * time.Second
		}
		cfg.Upstreams = append(cfg.Upstreams,
			Upstream{Name: UpstreamCustomer, BaseURL: cfg.CustomerURL, Timeout: cfg.CustomerTimeout})
	}
	g.cfg = cfg
	for _, u := range cfg.Upstreams {
		base, err := parseBase(u.BaseURL)
		if err != nil {
			return nil, fmt.Errorf("upstream %q: %w", u.Name, err)
		}
		if u.Timeout <= 0 {
			u.Timeout = 15 * time.Second
		}
		g.upstreams[u.Name] = &parsedUpstream{Upstream: u, base: base}
	}
	for _, r := range cfg.Routes {
		if !strings.HasPrefix(r.Prefix, "/") || strings.HasSuffix(r.Prefix, "/") {
			return nil, fmt.Errorf("route prefix %q must start with / and not end with /", r.Prefix)
		}
		if _, ok := g.upstreams[r.Upstream]; !ok {
			return nil, fmt.Errorf("route %q refers to unknown upstream %q", r.Prefix, r.Upstream)
		}
	}
	g.limiter = newLimiter(cfg.Account)
	g.client = &http.Client{
		// No Client.Timeout: each call gets its own context deadline.
		Transport: observability.WrapTransport(&http.Transport{
			Proxy:                 nil, // never pick up HTTP(S)_PROXY for internal calls
			MaxIdleConnsPerHost:   32,
			IdleConnTimeout:       60 * time.Second,
			ResponseHeaderTimeout: 0,
		}),
		// An upstream redirect is a bug, not something to follow with the caller's identity attached.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return g, nil
}

func parseBase(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("must be an http(s) URL with a host")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("must not contain credentials, a path, a query or a fragment")
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

// Routes lists the configured route prefixes (used to register Beego routes).
func (g *Gateway) Routes() []Route { return g.cfg.Routes }

// Match finds the route for a request path.
func (g *Gateway) Match(path string) (*Route, bool) {
	for i := range g.cfg.Routes {
		r := &g.cfg.Routes[i]
		if path == r.Prefix || strings.HasPrefix(path, r.Prefix+"/") {
			return r, true
		}
	}
	return nil, false
}

// ValidPath rejects paths that could escape the route prefix or confuse the
// upstream: encoded characters, backslashes, control characters, empty or dot
// segments. IDs in this API never need percent-encoding.
func ValidPath(p string) bool {
	if p == "" || p[0] != '/' || strings.ContainsAny(p, "%\\") {
		return false
	}
	for _, c := range []byte(p) {
		if c < 0x21 || c == 0x7f {
			return false
		}
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

var allowedMethods = map[string]bool{
	http.MethodGet: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodPatch: true, http.MethodDelete: true,
}

// Request is what the controller hands to Forward.
type Request struct {
	Method     string
	Path       string // decoded path, already checked with ValidPath
	RawQuery   string
	Body       []byte
	Header     http.Header // the app's headers; only a fixed allow-list is forwarded
	CustomerID string      // verified by Authenticate; "" for unauthenticated routes
}

// Reply is a translated upstream answer, ready to write to the app.
type Reply struct {
	Status   int
	Header   http.Header // response headers worth passing on (allow-list)
	Envelope responses.Envelope
}

// forwardedRequestHeaders is the complete list of app headers passed to
// upstreams. Everything else is dropped on purpose, including Authorization
// (upstreams get the verified X-Customer-Id instead), Cookie, X-Forwarded-*,
// X-Real-IP, and any X-Customer-Id/X-Internal-* the app tries to inject.
var forwardedRequestHeaders = []string{"Content-Type", "Accept", "Idempotency-Key", "If-Match"}

// passedResponseHeaders are the only upstream response headers returned to the
// app. X-Request-Id / X-Trace-Id are NOT in the list: the gateway sets them
// itself, exactly once.
var passedResponseHeaders = []string{"ETag", "Idempotent-Replayed", "Retry-After"}

// Prepare checks the method, path, query length and body size. It returns the
// route and a Failure to send to the app when the request must not go on.
func (g *Gateway) Prepare(method, path, rawQuery string, bodyLen int) (*Route, *Failure) {
	if !allowedMethods[method] {
		return nil, errMethod
	}
	if !ValidPath(path) {
		return nil, errNotFound
	}
	route, ok := g.Match(path)
	if !ok {
		return nil, errNotFound
	}
	if len(rawQuery) > 2048 {
		return nil, errQueryTooLong
	}
	if int64(bodyLen) > g.cfg.MaxRequestBytes {
		return nil, errTooLarge
	}
	return route, nil
}

// Authenticate turns an Authorization header into a verified customer ID by
// asking the authentication service. It never logs the token.
func (g *Gateway) Authenticate(ctx context.Context, authorization string) (string, *Failure) {
	token, ok := bearerToken(authorization)
	if !ok {
		return "", errUnauthenticated
	}
	if id, ok := g.authCache.get(token); ok {
		observability.Debug(ctx, "auth_cache_hit")
		return id, nil
	}
	id, fail := g.verifyToken(ctx, token)
	if fail != nil {
		return "", fail
	}
	g.authCache.put(token, id)
	return id, nil
}

// verifyToken asks the auth service whether a customer access token is valid
// and returns the customer ID inside it.
func (g *Gateway) verifyToken(ctx context.Context, token string) (string, *Failure) {
	body, _ := json.Marshal(map[string]string{"Value": token})
	hdr := http.Header{"Content-Type": {"application/json"}}
	rep, fail := g.call(ctx, UpstreamAuth, http.MethodPost, "/v1/auth/customer-token/verify", "", hdr, body)
	if fail != nil {
		if fail.Code == "client_closed_request" {
			return "", fail
		}
		return "", &Failure{Status: http.StatusServiceUnavailable, Code: "auth_unavailable", Message: "authentication service is unavailable"}
	}
	if rep.Status >= 500 {
		observability.Warn(ctx, "auth_bad_response", "status", rep.Status)
		return "", &Failure{Status: http.StatusBadGateway, Code: "auth_bad_response", Message: "authentication service returned an unexpected response"}
	}

	// The auth service answers HTTP 200 with a business StatusCode:
	// 200 valid, 605 invalid/expired, 703 could not validate.
	var out struct {
		StatusCode int
		Result     *struct{ CustomerId string }
	}
	if err := json.Unmarshal(rep.Body, &out); err != nil {
		observability.Warn(ctx, "auth_bad_response", "status", rep.Status)
		return "", &Failure{Status: http.StatusBadGateway, Code: "auth_bad_response", Message: "authentication service returned an unexpected response"}
	}
	if out.StatusCode != 200 || out.Result == nil || out.Result.CustomerId == "" {
		observability.Info(ctx, "auth_rejected", "auth_status", out.StatusCode)
		return "", errInvalidToken
	}
	if !validCustomerID(out.Result.CustomerId) {
		// Customer IDs are numeric. Anything else (for example a customer
		// NUMBER such as "CUST000012", which the auth service's refresh endpoint
		// puts in the token) would make the wallet service see a second,
		// different identity for the same person, so it is refused.
		observability.Warn(ctx, "auth_bad_customer_id")
		return "", errInvalidToken
	}
	return out.Result.CustomerId, nil
}

// validCustomerID accepts only the numeric IDs the customer service issues.
func validCustomerID(s string) bool {
	if s == "" || len(s) > 18 {
		return false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s[0] != '0' || s == "0"
}

func bearerToken(h string) (string, bool) {
	scheme, token, found := strings.Cut(strings.TrimSpace(h), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	if token == "" || len(token) > 4096 || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

// Forward makes ONE call to the route's upstream and translates the answer.
// ctx must be the request's context: it carries the trace IDs (forwarded on the
// call by the HTTP transport) and the client's cancellation.
func (g *Gateway) Forward(ctx context.Context, route *Route, in Request) (*Reply, *Failure) {
	hdr := http.Header{}
	for _, h := range forwardedRequestHeaders {
		if v := in.Header.Get(h); v != "" {
			hdr.Set(h, v)
		}
	}
	if in.CustomerID != "" {
		hdr.Set(HeaderCustomerID, in.CustomerID)
	}
	var body []byte
	switch in.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		body = in.Body
		if body == nil {
			body = []byte{}
		}
	}
	rep, fail := g.call(ctx, route.Upstream, in.Method, in.Path, in.RawQuery, hdr, body)
	if fail != nil {
		return nil, fail
	}
	return translate(ctx, route.Upstream, rep)
}

// translate converts an upstream answer into the app's envelope. The upstream
// body is never modified: only re-wrapped.
//
// Upstream services answer {StatusCode, Result, StatusMessage[, ErrorCode,
// RequestId, NextCursor]}. The app gets {Success, StatusMessage, Result[...]}
// with the SAME HTTP status.
func translate(ctx context.Context, name string, rep *rawReply) (*Reply, *Failure) {
	raw := rep.Body
	resp := struct {
		StatusCode int
		Header     http.Header
	}{rep.Status, rep.Header}
	bad := func(reason string) (*Reply, *Failure) {
		observability.Warn(ctx, "upstream_bad_response", "upstream", name, "upstream_status", resp.StatusCode, "reason", reason)
		return nil, &Failure{Status: http.StatusBadGateway, Code: "upstream_bad_response", Message: "the service returned an unexpected response"}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 && resp.StatusCode < 400 || resp.StatusCode >= 600 {
		return bad("unexpected_status") // 1xx, redirects
	}

	var up struct {
		Result        json.RawMessage
		StatusMessage string
		ErrorCode     string
		NextCursor    string
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &up); err != nil {
			return bad("not_json")
		}
	} else if resp.StatusCode >= 400 {
		return bad("empty_body")
	}

	env := responses.Envelope{
		Success:       resp.StatusCode < 300,
		StatusMessage: up.StatusMessage,
		Result:        up.Result,
		NextCursor:    up.NextCursor,
	}
	if env.StatusMessage == "" {
		env.StatusMessage = http.StatusText(resp.StatusCode)
	}
	if len(env.Result) == 0 {
		env.Result = json.RawMessage("null")
	}
	if !env.Success {
		env.ErrorCode = up.ErrorCode
		if env.ErrorCode == "" {
			env.ErrorCode = "upstream_error"
		}
		env.RequestId = observability.RequestIDFrom(ctx)
	}

	hdr := http.Header{}
	for _, h := range passedResponseHeaders {
		if v := resp.Header.Get(h); v != "" {
			hdr.Set(h, v)
		}
	}
	return &Reply{Status: resp.StatusCode, Header: hdr, Envelope: env}, nil
}
