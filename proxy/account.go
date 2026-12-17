package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"riddlers_gateway_service/observability"
	"riddlers_gateway_service/structs/responses"
)

// Account features: sign-up, sign-in, sign-out, "who am I" and phone look-up.
// They combine the authentication service (credentials, tokens) and the
// customer management service (the customer record).

var (
	phoneRe = regexp.MustCompile(`^\+?[0-9]{7,15}$`)
	pinRe   = regexp.MustCompile(`^[0-9]{4,6}$`)
)

// Profile is the only customer data the app ever receives.
type Profile struct {
	CustomerId     string
	CustomerNumber string
	Name           string
	Phone          string
	Email          string
}

// Session is what sign-in and sign-up return.
//
// The auth service also issues a refresh token, but its refresh endpoint puts a
// different identifier in the new token (see README), so the gateway has no
// refresh route and does not hand that secret to the app.
type Session struct {
	AccessToken string
	TokenType   string
	ExpiresIn   int64
	Customer    *Profile
}

type RegisterRequest struct {
	Name  string
	Phone string
	Pin   string
	Email string
}

type LoginRequest struct {
	Phone string
	Pin   string
}

var (
	errBadRequest = func(msg string) *Failure {
		return &Failure{Status: http.StatusBadRequest, Code: "invalid_request", Message: msg}
	}
	errBadLogin    = &Failure{Status: http.StatusUnauthorized, Code: "invalid_credentials", Message: "incorrect phone number or PIN"}
	errPhoneTaken  = &Failure{Status: http.StatusConflict, Code: "account_exists", Message: "an account with this phone number or email already exists"}
	errUpstreamBad = func(code string) *Failure {
		return &Failure{Status: http.StatusBadGateway, Code: code, Message: "the service returned an unexpected response"}
	}
	errInternal = &Failure{Status: http.StatusInternalServerError, Code: "internal_error", Message: "internal server error"}
)

func okReply(status int, msg string, result any) (*Reply, *Failure) {
	b, err := json.Marshal(result)
	if err != nil {
		return nil, errInternal
	}
	return &Reply{Status: status, Header: http.Header{}, Envelope: responses.Envelope{
		Success: true, StatusMessage: msg, Result: b}}, nil
}

func normalizePhone(p string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(p) {
		if r == ' ' || r == '-' || r == '(' || r == ')' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func hashKey(prefix, v string) string {
	h := sha256.Sum256([]byte(v))
	return prefix + hex.EncodeToString(h[:8])
}

func cleanText(s string, max int) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len([]rune(s)) > max {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return s, true
}

func validEmail(s string) bool {
	return len(s) <= 254 && !strings.ContainsAny(s, " \t\r\n") &&
		strings.Count(s, "@") == 1 && !strings.HasPrefix(s, "@") && !strings.HasSuffix(s, "@")
}

// Login checks the phone number and PIN and returns a session.
//
// A 4-digit PIN can be guessed in 10,000 tries, so failures are counted per
// phone number and per client IP and the sign-in is refused for the rest of
// the window once the limit is reached.
func (g *Gateway) Login(ctx context.Context, clientIP string, in LoginRequest) (*Reply, *Failure) {
	phone := normalizePhone(in.Phone)
	if !phoneRe.MatchString(phone) || !pinRe.MatchString(in.Pin) {
		return nil, errBadRequest("enter a valid phone number and PIN")
	}
	cfg := g.limiter.cfg
	phoneKey, ipKey := hashKey("login:p:", phone), "login:ip:"+clientIP
	if g.limiter.blocked(phoneKey, cfg.MaxFailuresPerPhone, cfg.LoginWindow) ||
		g.limiter.blocked(ipKey, cfg.MaxFailuresPerIP, cfg.LoginWindow) {
		observability.Warn(ctx, "login_throttled")
		return nil, &Failure{http.StatusTooManyRequests, "too_many_attempts",
			"too many attempts, try again in a few minutes", int(cfg.LoginWindow.Seconds())}
	}

	sess, fail := g.signIn(ctx, phone, in.Pin)
	if fail != nil {
		if fail.Code == "invalid_credentials" {
			g.limiter.add(phoneKey, cfg.MaxFailuresPerPhone, cfg.LoginWindow)
			g.limiter.add(ipKey, cfg.MaxFailuresPerIP, cfg.LoginWindow)
			observability.Info(ctx, "login_failed")
		}
		return nil, fail
	}
	g.limiter.reset(phoneKey)
	observability.Info(ctx, "login_succeeded")
	return okReply(http.StatusOK, "Signed in", sess)
}

// signIn runs the credential check, reads who the token belongs to and loads
// the profile. It does not touch the throttle.
func (g *Gateway) signIn(ctx context.Context, phone, pin string) (*Session, *Failure) {
	body, _ := json.Marshal(map[string]string{"Username": phone, "Password": pin})
	rep, fail := g.call(ctx, UpstreamAuth, http.MethodPost, "/v1/auth/validate-customer-credentials/token", "",
		http.Header{"Content-Type": {"application/json"}}, body)
	if fail != nil {
		if fail.Code == "client_closed_request" {
			return nil, fail
		}
		return nil, &Failure{Status: http.StatusServiceUnavailable, Code: "auth_unavailable", Message: "authentication service is unavailable"}
	}
	lr, ok := parseLegacy(rep)
	if !ok {
		return nil, errUpstreamBad("auth_bad_response")
	}
	switch {
	case lr.StatusCode == 605, lr.StatusCode == 401, lr.StatusCode == 607:
		// Unknown phone, wrong PIN and disabled account look the same to the app.
		return nil, errBadLogin
	case !legacyOK(lr.StatusCode):
		observability.Warn(ctx, "auth_unexpected_code", "auth_status", lr.StatusCode)
		return nil, errUpstreamBad("auth_bad_response")
	}
	var res struct {
		Token *struct {
			AccessToken  string
			RefreshToken string
			TokenType    string
			ExpiresIn    int64
		}
	}
	if json.Unmarshal(lr.Result, &res) != nil || res.Token == nil || res.Token.AccessToken == "" {
		return nil, errUpstreamBad("auth_bad_response")
	}

	id, fail := g.verifyToken(ctx, res.Token.AccessToken)
	if fail != nil {
		return nil, fail
	}
	g.authCache.put(res.Token.AccessToken, id) // the next request skips the verify call

	sess := &Session{
		AccessToken: res.Token.AccessToken,
		TokenType:   "Bearer",
		ExpiresIn:   res.Token.ExpiresIn,
	}
	if sess.ExpiresIn <= 0 {
		sess.ExpiresIn = 3600
	}
	if p, f := g.Profile(ctx, id); f == nil {
		sess.Customer = p
	} else {
		observability.Warn(ctx, "profile_unavailable_at_login", "code", f.Code)
		sess.Customer = &Profile{CustomerId: id}
	}
	return sess, nil
}

// Register creates the customer, stores their credentials, then signs them in.
func (g *Gateway) Register(ctx context.Context, clientIP string, in RegisterRequest) (*Reply, *Failure) {
	if g.upstreams[UpstreamCustomer] == nil {
		return nil, &Failure{Status: http.StatusNotImplemented, Code: "not_configured", Message: "sign-up is not available"}
	}
	name, ok := cleanText(in.Name, 100)
	phone := normalizePhone(in.Phone)
	email := strings.TrimSpace(in.Email)
	switch {
	case !ok:
		return nil, errBadRequest("enter your name")
	case !phoneRe.MatchString(phone):
		return nil, errBadRequest("enter a valid phone number")
	case !pinRe.MatchString(in.Pin):
		return nil, errBadRequest("the PIN must be 4 to 6 digits")
	case email != "" && !validEmail(email):
		return nil, errBadRequest("enter a valid email address")
	}
	cfg := g.limiter.cfg
	if g.limiter.add("signup:ip:"+clientIP, cfg.MaxSignupsPerIP, cfg.LoginWindow) {
		observability.Warn(ctx, "signup_throttled")
		return nil, &Failure{http.StatusTooManyRequests, "too_many_attempts",
			"too many attempts, try again in a few minutes", int(cfg.LoginWindow.Seconds())}
	}

	// 1. The customer record (multipart form, which is what that endpoint reads).
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	for k, v := range map[string]string{
		"Name": name, "PhoneNumber": phone, "Email": email,
		"Category": cfg.SignupCategory, "Branch": cfg.SignupBranch, "AddedBy": cfg.SignupAddedBy,
		"Dob": cfg.SignupDob, "Status": "ACTIVE",
	} {
		_ = mw.WriteField(k, v)
	}
	_ = mw.Close()
	rep, fail := g.call(ctx, UpstreamCustomer, http.MethodPost, "/v1/customers/add-customer", "",
		http.Header{"Content-Type": {mw.FormDataContentType()}}, form.Bytes())
	if fail != nil {
		return nil, fail
	}
	lr, ok := parseLegacy(rep)
	if !ok {
		return nil, errUpstreamBad("customer_bad_response")
	}
	if lr.StatusCode == 607 {
		return nil, errPhoneTaken
	}
	if !legacyOK(lr.StatusCode) {
		observability.Error(ctx, "signup_customer_rejected", "customer_status", lr.StatusCode)
		return nil, &Failure{Status: http.StatusBadGateway, Code: "signup_failed", Message: "we could not create your account, try again later"}
	}
	var cust struct{ CustomerId int64 }
	if json.Unmarshal(lr.Result, &cust) != nil || cust.CustomerId <= 0 {
		return nil, errUpstreamBad("customer_bad_response")
	}
	customerID := formatID(cust.CustomerId)

	// 2. The credentials. The PIN is the password; the plaintext "Pin" column
	// of that table is left empty on purpose.
	cb, _ := json.Marshal(map[string]string{"CustomerId": customerID, "Username": phone, "Password": in.Pin, "Pin": ""})
	rep, fail = g.call(ctx, UpstreamAuth, http.MethodPost, "/v1/auth/add-customer-credential", "",
		http.Header{"Content-Type": {"application/json"}}, cb)
	var credOK bool
	if fail == nil {
		if cl, ok := parseLegacy(rep); ok && legacyOK(cl.StatusCode) {
			credOK = true
		}
	}
	if !credOK {
		observability.Error(ctx, "signup_credentials_failed")
		g.rollbackCustomer(ctx, customerID)
		if fail != nil && fail.Code == "client_closed_request" {
			return nil, fail
		}
		return nil, &Failure{Status: http.StatusBadGateway, Code: "signup_failed", Message: "we could not create your account, try again later"}
	}

	// 3. Sign in.
	sess, fail := g.signIn(ctx, phone, in.Pin)
	if fail != nil {
		observability.Warn(ctx, "signup_signin_failed", "code", fail.Code)
		return nil, &Failure{Status: http.StatusBadGateway, Code: "signup_incomplete", Message: "your account was created, please sign in"}
	}
	observability.Info(ctx, "signup_succeeded")
	return okReply(http.StatusCreated, "Account created", sess)
}

// rollbackCustomer removes a customer whose credentials could not be stored,
// so the phone number is not left blocked by a half-made account.
func (g *Gateway) rollbackCustomer(ctx context.Context, customerID string) {
	// Use a fresh deadline: the request context may be the reason we are here.
	rep, fail := g.call(context.WithoutCancel(ctx), UpstreamCustomer, http.MethodDelete,
		"/v1/customers/"+customerID, "", http.Header{}, nil)
	if fail != nil || rep.Status >= 300 {
		observability.Error(ctx, "signup_rollback_failed")
		return
	}
	observability.Info(ctx, "signup_rolled_back")
}

// Logout revokes the access token and forgets it locally. It reports success
// even when the auth service cannot be reached: the app discards its tokens
// either way, and a failure is logged.
func (g *Gateway) Logout(ctx context.Context, token string) (*Reply, *Failure) {
	g.authCache.delete(token)
	body, _ := json.Marshal(map[string]string{"Token": token})
	rep, fail := g.call(ctx, UpstreamAuth, http.MethodPost, "/v1/auth/expire-customer-token", "",
		http.Header{"Content-Type": {"application/json"}}, body)
	switch {
	case fail != nil:
		observability.Warn(ctx, "logout_revoke_failed", "code", fail.Code)
	default:
		if lr, ok := parseLegacy(rep); !ok || !legacyOK(lr.StatusCode) {
			observability.Info(ctx, "logout_revoke_not_applied")
		}
	}
	return okReply(http.StatusOK, "Signed out", nil)
}

// Token returns the bearer token from an Authorization header.
func Token(authorization string) (string, bool) { return bearerToken(authorization) }

// Profile loads the caller's own customer record.
func (g *Gateway) Profile(ctx context.Context, customerID string) (*Profile, *Failure) {
	rep, fail := g.call(ctx, UpstreamCustomer, http.MethodGet, "/v1/customers/"+customerID, "", http.Header{}, nil)
	if fail != nil {
		return nil, fail
	}
	lr, ok := parseLegacy(rep)
	if !ok {
		return nil, errUpstreamBad("customer_bad_response")
	}
	if lr.StatusCode == 608 || lr.StatusCode == 708 {
		return nil, &Failure{Status: http.StatusNotFound, Code: "not_found", Message: "customer not found"}
	}
	if !legacyOK(lr.StatusCode) {
		return nil, errUpstreamBad("customer_bad_response")
	}
	var c struct {
		CustomerId     int64
		CustomerNumber string
		FullName       string
		Email          string
		PhoneNumber    string
	}
	if json.Unmarshal(lr.Result, &c) != nil || c.CustomerId <= 0 || formatID(c.CustomerId) != customerID {
		return nil, errUpstreamBad("customer_bad_response")
	}
	return &Profile{
		CustomerId: customerID, CustomerNumber: c.CustomerNumber,
		Name: c.FullName, Phone: c.PhoneNumber, Email: c.Email,
	}, nil
}

// Me answers GET /v1/me.
func (g *Gateway) Me(ctx context.Context, customerID string) (*Reply, *Failure) {
	p, fail := g.Profile(ctx, customerID)
	if fail != nil {
		return nil, fail
	}
	return okReply(http.StatusOK, "OK", p)
}

// Lookup finds a customer by phone number so the app can invite them to a
// shared wallet. It returns the ID and first name only, and each caller gets a
// limited number of look-ups per minute so the endpoint cannot be used to
// walk through phone numbers.
func (g *Gateway) Lookup(ctx context.Context, callerID, phoneIn string) (*Reply, *Failure) {
	phone := normalizePhone(phoneIn)
	if !phoneRe.MatchString(phone) {
		return nil, errBadRequest("enter a valid phone number")
	}
	if g.limiter.add("lookup:"+callerID, g.limiter.cfg.MaxLookupsPerMin, 60e9) {
		return nil, &Failure{Status: http.StatusTooManyRequests, Code: "too_many_attempts", Message: "too many look-ups, slow down", RetryAfter: 60}
	}
	rep, fail := g.call(ctx, UpstreamCustomer, http.MethodGet,
		"/v1/customers/phone-number/"+url.PathEscape(phone), "", http.Header{}, nil)
	if fail != nil {
		return nil, fail
	}
	lr, ok := parseLegacy(rep)
	if !ok {
		return nil, errUpstreamBad("customer_bad_response")
	}
	if !legacyOK(lr.StatusCode) {
		return nil, &Failure{Status: http.StatusNotFound, Code: "not_found", Message: "no customer with that phone number"}
	}
	var c struct {
		CustomerId int64
		FullName   string
	}
	if json.Unmarshal(lr.Result, &c) != nil || c.CustomerId <= 0 {
		return nil, &Failure{Status: http.StatusNotFound, Code: "not_found", Message: "no customer with that phone number"}
	}
	first := strings.Fields(c.FullName)
	name := ""
	if len(first) > 0 {
		name = first[0]
	}
	return okReply(http.StatusOK, "OK", map[string]string{"CustomerId": formatID(c.CustomerId), "Name": name})
}

func formatID(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
