package tests

import (
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"riddlers_gateway_service/proxy"
	"strings"
	"testing"
	"time"
)

const (
	acctToken   = "access.jwt.SECRETTOKEN"
	acctRefresh = "refresh-SECRETREFRESH"
	acctID      = "7342911"
	acctPhone   = "0244123456"
	acctPin     = "4827"
)

// accountFakes makes the auth and customer fakes behave like the real services.
func accountFakes(e *env) {
	e.authH = func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/validate-customer-credentials/token":
			var in map[string]string
			_ = jsonDecode(e.authBody, &in)
			if in["Username"] == acctPhone && in["Password"] == acctPin {
				_, _ = io.WriteString(w, `{"StatusCode":200,"StatusDesc":"Tokens generated successfully","Result":{"UserType":"CUSTOMER","Token":{"AccessToken":"`+acctToken+`","RefreshToken":"`+acctRefresh+`","TokenType":"Bearer","ExpiresIn":3600}}}`)
				return
			}
			_, _ = io.WriteString(w, `{"StatusCode":605,"StatusDesc":"Incorrect password","Result":{"UserType":"CUSTOMER","Token":{"AccessToken":"","RefreshToken":""}}}`)
		case "/v1/auth/customer-token/verify":
			if strings.Contains(e.authBody, acctToken) {
				_, _ = io.WriteString(w, `{"StatusCode":200,"Result":{"CustomerId":"`+acctID+`"},"StatusDesc":"Token is valid"}`)
				return
			}
			_, _ = io.WriteString(w, `{"StatusCode":605,"Result":null,"StatusDesc":"Invalid token"}`)
		case "/v1/auth/add-customer-credential":
			_, _ = io.WriteString(w, `{"StatusCode":200,"StatusDesc":"Customer credential added successfully","Result":"ok"}`)
		case "/v1/auth/expire-customer-token":
			_, _ = io.WriteString(w, `{"StatusCode":200,"Value":"","StatusDesc":"Customer expired"}`)
		default:
			http.NotFound(w, r)
		}
	}
	e.custH = func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/customers/"+acctID:
			_, _ = io.WriteString(w, `{"StatusCode":200,"StatusDesc":"ok","Result":{"CustomerId":7342911,"CustomerNumber":"CUST7342911","FullName":"Ama Mensah","Email":"ama@example.com","PhoneNumber":"0244123456","IdentificationNumber":"GHA-SECRET","Dob":"1990-01-01T00:00:00Z","Location":"Accra"}}`)
		case r.Method == "GET" && r.URL.Path == "/v1/customers/phone-number/0200000001":
			_, _ = io.WriteString(w, `{"StatusCode":200,"StatusDesc":"ok","Result":{"CustomerId":88,"FullName":"Kofi Boateng","Email":"k@example.com","PhoneNumber":"0200000001"}}`)
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/customers/phone-number/"):
			_, _ = io.WriteString(w, `{"StatusCode":608,"Result":null,"StatusDesc":"Error fetching customer sql: no rows"}`)
		case r.Method == "POST" && r.URL.Path == "/v1/customers/add-customer":
			_, _ = io.WriteString(w, `{"StatusCode":200,"StatusDesc":"Customer added successfully","Result":{"CustomerId":7342911}}`)
		case r.Method == "DELETE":
			_, _ = io.WriteString(w, `{"StatusCode":200}`)
		default:
			http.NotFound(w, r)
		}
	}
}

func (e *env) countAuthPath(path string) int {
	n := 0
	for _, r := range e.authReqs {
		if r.Path == path {
			n++
		}
	}
	return n
}

func login(e *env, phone, pin string) (code int, body map[string]any, hdr http.Header) {
	rec := e.do("POST", "/v1/auth/login", `{"Phone":"`+phone+`","Pin":"`+pin+`"}`, ids)
	return rec.Code, decode(e.t, rec), rec.Header()
}

func TestLoginSuccess(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	e.useCache(time.Minute)
	code, m, _ := login(e, acctPhone, acctPin)
	hasShape(t, m)
	if code != 200 || m["Success"] != true {
		t.Fatalf("%d %v", code, m)
	}
	res := m["Result"].(map[string]any)
	if res["AccessToken"] != acctToken || res["TokenType"] != "Bearer" {
		t.Fatalf("session %v", res)
	}
	cust := res["Customer"].(map[string]any)
	if cust["CustomerId"] != acctID || cust["Name"] != "Ama Mensah" || cust["Phone"] != acctPhone {
		t.Fatalf("customer %v", cust)
	}
	if _, has := res["RefreshToken"]; has || strings.Contains(string(mustJSON(m)), acctRefresh) {
		t.Fatal("refresh token must not be returned to the app")
	}
	for _, leak := range []string{"GHA-SECRET", "Dob", "Location", "IdentificationNumber"} {
		if strings.Contains(string(mustJSON(m)), leak) {
			t.Fatalf("profile leaked %s", leak)
		}
	}
	// ids propagated to every upstream hop is covered by the transport; the new token works without another verify
	before := e.countAuthPath("/v1/auth/customer-token/verify")
	rec := e.do("GET", "/v1/wallets", "", map[string]string{"Authorization": "Bearer " + acctToken})
	if rec.Code != 200 || e.gotWallet.Header.Get("X-Customer-Id") != acctID {
		t.Fatalf("%d %v", rec.Code, e.gotWallet.Header)
	}
	if e.countAuthPath("/v1/auth/customer-token/verify") != before {
		t.Fatal("login did not seed the token cache")
	}
}

func TestLoginFailuresLookAlike(t *testing.T) {
	cases := map[string]string{
		"wrong pin": `{"StatusCode":605,"StatusDesc":"Incorrect password"}`,
		"unknown":   `{"StatusCode":605,"StatusDesc":"Unidentified customer"}`,
		"inactive":  `{"StatusCode":607,"StatusDesc":"Inactive Customer"}`,
		"not found": `{"StatusCode":401,"StatusDesc":"Customer not found"}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			accountFakes(e)
			e.authH = func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, body) }
			code, m, _ := login(e, acctPhone, acctPin)
			if code != 401 || m["ErrorCode"] != "invalid_credentials" || m["Success"] != false {
				t.Fatalf("%d %v", code, m)
			}
			if m["StatusMessage"] != "incorrect phone number or PIN" {
				t.Fatalf("message differs: %v", m["StatusMessage"])
			}
		})
	}
}

func TestLoginValidationAndUpstreamErrors(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	for _, c := range [][2]string{{"abc", "1234"}, {acctPhone, "12"}, {acctPhone, "abcd"}, {"", ""}} {
		if code, m, _ := login(e, c[0], c[1]); code != 400 || m["ErrorCode"] != "invalid_request" {
			t.Fatalf("%v -> %d %v", c, code, m)
		}
	}
	if rec := e.do("POST", "/v1/auth/login", `not json`, nil); rec.Code != 400 {
		t.Fatalf("bad json -> %d", rec.Code)
	}
	if len(e.authReqs) != 0 {
		t.Fatal("invalid input reached the auth service")
	}
	e.authH = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = io.WriteString(w, `{"error":{"code":"internal_error"}}`)
	}
	if code, m, _ := login(e, acctPhone, acctPin); code != 502 || m["ErrorCode"] != "auth_bad_response" {
		t.Fatalf("%d %v", code, m)
	}
	e.auth.Close()
	if code, m, _ := login(e, acctPhone, acctPin); code != 503 || m["ErrorCode"] != "auth_unavailable" {
		t.Fatalf("%d %v", code, m)
	}
}

func TestLoginThrottled(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	e.useGateway(e.wallet.URL, 0) // fresh limiter
	for i := 0; i < 5; i++ {
		if code, _, _ := login(e, acctPhone, "0000"); code != 401 {
			t.Fatalf("attempt %d -> %d", i, code)
		}
	}
	n := len(e.authReqs)
	code, m, hdr := login(e, acctPhone, acctPin) // the CORRECT pin is refused too
	if code != 429 || m["ErrorCode"] != "too_many_attempts" || hdr.Get("Retry-After") == "" {
		t.Fatalf("%d %v %v", code, m, hdr)
	}
	if len(e.authReqs) != n {
		t.Fatal("throttled login still reached the auth service")
	}
	// another phone number is not affected by this phone's failures
	if code, _, _ := login(e, "0244999999", "0000"); code != 401 {
		t.Fatalf("other phone -> %d", code)
	}
	if hdr.Get("X-Request-Id") == "" {
		t.Fatal("no request id on 429")
	}
}

func TestLoginSuccessResetsFailures(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	e.useGateway(e.wallet.URL, 0)
	for i := 0; i < 4; i++ {
		login(e, acctPhone, "0000")
	}
	if code, _, _ := login(e, acctPhone, acctPin); code != 200 {
		t.Fatalf("%d", code)
	}
	for i := 0; i < 4; i++ {
		if code, _, _ := login(e, acctPhone, "0000"); code != 401 {
			t.Fatalf("counter not reset: %d", code)
		}
	}
}

func multipartFields(t *testing.T, r recorded) map[string]string {
	t.Helper()
	mt, params, err := mime.ParseMediaType(r.ContentType)
	if err != nil || mt != "multipart/form-data" {
		t.Fatalf("content type %q", r.ContentType)
	}
	mr := multipart.NewReader(strings.NewReader(r.Body), params["boundary"])
	out := map[string]string{}
	for {
		p, err := mr.NextPart()
		if err != nil {
			break
		}
		b, _ := io.ReadAll(p)
		out[p.FormName()] = string(b)
	}
	return out
}

func register(e *env, body string) *httptestRec {
	return e.do("POST", "/v1/auth/register", body, ids)
}

func TestRegisterSuccess(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	rec := register(e, `{"Name":"  Ama Mensah ","Phone":"0244 123 456","Pin":"4827","Email":"ama@example.com"}`)
	m := decode(t, rec)
	if rec.Code != 201 || m["Success"] != true {
		t.Fatalf("%d %v", rec.Code, m)
	}
	if m["Result"].(map[string]any)["AccessToken"] != acctToken {
		t.Fatalf("no session: %v", m)
	}
	var add recorded
	for _, r := range e.custReqs {
		if r.Path == "/v1/customers/add-customer" {
			add = r
		}
	}
	f := multipartFields(t, add)
	if f["Name"] != "Ama Mensah" || f["PhoneNumber"] != acctPhone || f["Email"] != "ama@example.com" ||
		f["Status"] != "ACTIVE" || f["Category"] != "1" || f["Branch"] != "1" || f["AddedBy"] != "1" || f["Dob"] != "2000-01-01" {
		t.Fatalf("fields %v", f)
	}
	var cred recorded
	for _, r := range e.authReqs {
		if r.Path == "/v1/auth/add-customer-credential" {
			cred = r
		}
	}
	var cb map[string]string
	_ = jsonDecode(cred.Body, &cb)
	if cb["CustomerId"] != acctID || cb["Username"] != acctPhone || cb["Password"] != acctPin || cb["Pin"] != "" {
		t.Fatalf("credential body %v", cb)
	}
}

func TestRegisterValidation(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	bad := []string{
		`{"Name":"","Phone":"0244123456","Pin":"4827"}`,
		`{"Name":"A","Phone":"12","Pin":"4827"}`,
		`{"Name":"A","Phone":"0244123456","Pin":"12"}`,
		`{"Name":"A","Phone":"0244123456","Pin":"4827","Email":"nope"}`,
		`{"Name":"A\u0000B","Phone":"0244123456","Pin":"4827"}`,
		`{"Name":"` + strings.Repeat("x", 101) + `","Phone":"0244123456","Pin":"4827"}`,
	}
	for _, b := range bad {
		if rec := register(e, b); rec.Code != 400 {
			t.Errorf("%.40s -> %d", b, rec.Code)
		}
	}
	if len(e.custReqs)+len(e.authReqs) != 0 {
		t.Fatal("invalid sign-up reached a service")
	}
}

func TestRegisterDuplicate(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	inner := e.custH
	e.custH = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/customers/add-customer" {
			_, _ = io.WriteString(w, `{"StatusCode":607,"Result":null,"StatusDesc":"Customer with the same email or phone number already exists"}`)
			return
		}
		inner(w, r)
	}
	rec := register(e, `{"Name":"A","Phone":"0244123456","Pin":"4827"}`)
	if rec.Code != 409 || decode(t, rec)["ErrorCode"] != "account_exists" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if e.countAuthPath("/v1/auth/add-customer-credential") != 0 {
		t.Fatal("credentials created for a duplicate")
	}
}

func TestRegisterRollsBackWhenCredentialsFail(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	inner := e.authH
	e.authH = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/add-customer-credential" {
			_, _ = io.WriteString(w, `{"StatusCode":401,"StatusDesc":"Unauthorized","Result":"Error 1062 duplicate"}`)
			return
		}
		inner(w, r)
	}
	rec := register(e, `{"Name":"A","Phone":"0244123456","Pin":"4827"}`)
	if rec.Code != 502 || decode(t, rec)["ErrorCode"] != "signup_failed" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	deleted := false
	for _, r := range e.custReqs {
		if r.Method == "DELETE" && r.Path == "/v1/customers/"+acctID {
			deleted = true
		}
	}
	if !deleted {
		t.Fatal("orphan customer was not removed")
	}
	if strings.Contains(rec.Body.String(), "1062") {
		t.Fatal("upstream detail leaked")
	}
}

func TestRegisterThrottledPerIP(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	e.useGateway(e.wallet.URL, 0)
	var last int
	for i := 0; i < 12; i++ {
		last = register(e, `{"Name":"A","Phone":"0244123456","Pin":"4827"}`).Code
	}
	if last != 429 {
		t.Fatalf("12th sign-up -> %d", last)
	}
}

func TestLogout(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	e.useCache(time.Minute)
	login(e, acctPhone, acctPin)
	rec := e.do("POST", "/v1/auth/logout", "", map[string]string{"Authorization": "Bearer " + acctToken})
	if rec.Code != 200 || decode(t, rec)["Success"] != true {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	var exp recorded
	for _, r := range e.authReqs {
		if r.Path == "/v1/auth/expire-customer-token" {
			exp = r
		}
	}
	if !strings.Contains(exp.Body, acctToken) {
		t.Fatalf("token not revoked: %+v", exp)
	}
	// cache entry gone: the next request has to verify again
	before := e.countAuthPath("/v1/auth/customer-token/verify")
	e.do("GET", "/v1/me", "", map[string]string{"Authorization": "Bearer " + acctToken})
	if e.countAuthPath("/v1/auth/customer-token/verify") != before+1 {
		t.Fatal("token still cached after logout")
	}
	if rec := e.do("POST", "/v1/auth/logout", "", nil); rec.Code != 401 {
		t.Fatalf("logout without token -> %d", rec.Code)
	}
}

func TestMe(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	rec := e.do("GET", "/v1/me", "", map[string]string{"Authorization": "Bearer " + acctToken})
	m := decode(t, rec)
	res, _ := m["Result"].(map[string]any)
	if rec.Code != 200 || res["Name"] != "Ama Mensah" || res["CustomerId"] != acctID || res["Email"] != "ama@example.com" {
		t.Fatalf("%d %v", rec.Code, m)
	}
	if strings.Contains(rec.Body.String(), "GHA-SECRET") {
		t.Fatal("profile leaked ID number")
	}
	if rec := e.do("GET", "/v1/me", "", nil); rec.Code != 401 {
		t.Fatalf("no token -> %d", rec.Code)
	}
}

func TestMeRejectsWrongCustomerRecord(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	e.custH = func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"StatusCode":200,"Result":{"CustomerId":999,"FullName":"Someone Else"}}`)
	}
	rec := e.do("GET", "/v1/me", "", map[string]string{"Authorization": "Bearer " + acctToken})
	if rec.Code != 502 || strings.Contains(rec.Body.String(), "Someone Else") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestLookup(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	h := map[string]string{"Authorization": "Bearer " + acctToken}
	rec := e.do("POST", "/v1/customers/lookup", `{"Phone":"0200000001"}`, h)
	m := decode(t, rec)
	res, _ := m["Result"].(map[string]any)
	if rec.Code != 200 || res["CustomerId"] != "88" || res["Name"] != "Kofi" {
		t.Fatalf("%d %v", rec.Code, m)
	}
	if strings.Contains(rec.Body.String(), "Boateng") || strings.Contains(rec.Body.String(), "k@example.com") {
		t.Fatal("lookup leaked more than id and first name")
	}
	if rec := e.do("POST", "/v1/customers/lookup", `{"Phone":"0200000002"}`, h); rec.Code != 404 || decode(t, rec)["ErrorCode"] != "not_found" {
		t.Fatalf("unknown phone -> %d", rec.Code)
	}
	if rec := e.do("POST", "/v1/customers/lookup", `{"Phone":"x"}`, h); rec.Code != 400 {
		t.Fatalf("bad phone -> %d", rec.Code)
	}
	if rec := e.do("POST", "/v1/customers/lookup", `{"Phone":"0200000001"}`, nil); rec.Code != 401 {
		t.Fatalf("anonymous -> %d", rec.Code)
	}
}

func TestLookupThrottled(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	e.useGateway(e.wallet.URL, 0)
	h := map[string]string{"Authorization": "Bearer " + acctToken}
	var last int
	for i := 0; i < 35; i++ {
		last = e.do("POST", "/v1/customers/lookup", `{"Phone":"0200000002"}`, h).Code
	}
	if last != 429 {
		t.Fatalf("35th lookup -> %d", last)
	}
}

func TestAccountLogsHoldNoSecrets(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	login(e, acctPhone, acctPin)
	login(e, acctPhone, "0000")
	register(e, `{"Name":"Ama Mensah","Phone":"0244123456","Pin":"4827","Email":"ama@example.com"}`)
	e.do("GET", "/v1/me", "", map[string]string{"Authorization": "Bearer " + acctToken})
	e.do("POST", "/v1/customers/lookup", `{"Phone":"0200000001"}`, map[string]string{"Authorization": "Bearer " + acctToken})
	logs := e.logs.String()
	for _, s := range []string{"SECRETTOKEN", "SECRETREFRESH", acctPhone, acctPin, "0200000001", "Ama", "Mensah", "ama@example.com", acctID} {
		if strings.Contains(logs, s) {
			t.Errorf("logs contain %q", s)
		}
	}
	// every request: exactly one access line
	if n := len(e.accessLines()); n != 5 {
		t.Fatalf("want 5 access lines, got %d", n)
	}
}

func TestExistingAccountRoutesRejectWrongMethod(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	for _, c := range [][2]string{{"GET", "/v1/auth/login"}, {"GET", "/v1/auth/register"}, {"POST", "/v1/me"}} {
		if rec := e.do(c[0], c[1], "", ids); rec.Code != 404 && rec.Code != 405 {
			t.Errorf("%s %s -> %d", c[0], c[1], rec.Code)
		}
	}
}

func TestLoginThrottledPerIPAcrossPhones(t *testing.T) {
	e := newEnv(t)
	accountFakes(e)
	e.useAccountConfig(e.wallet.URL, 0, proxy.AccountConfig{MaxFailuresPerPhone: 100, MaxFailuresPerIP: 3}, 0)
	for i, phone := range []string{"0244000001", "0244000002", "0244000003"} {
		if code, _, _ := login(e, phone, "0000"); code != 401 {
			t.Fatalf("attempt %d -> %d", i, code)
		}
	}
	if code, _, _ := login(e, "0244000004", "0000"); code != 429 {
		t.Fatalf("4th phone from the same IP -> %d", code)
	}
}
