package controllers

import (
	"encoding/json"
	"net/http"

	"riddlers_gateway_service/middleware"
	"riddlers_gateway_service/proxy"
)

// AccountController handles sign-up, sign-in, sign-out, the caller's own
// profile and phone look-up. Everything else goes through GatewayController.
type AccountController struct {
	BaseController
}

const maxAccountBody = 4 << 10

// body decodes a small JSON request body. It answers 400/413 itself.
func (c *AccountController) body(v any) bool {
	raw := c.Ctx.Input.RequestBody
	if len(raw) > maxAccountBody {
		c.Fail(&proxy.Failure{Status: http.StatusRequestEntityTooLarge, Code: "payload_too_large", Message: "request body is too large"})
		return false
	}
	if err := json.Unmarshal(raw, v); err != nil {
		c.Fail(&proxy.Failure{Status: http.StatusBadRequest, Code: "invalid_request", Message: "the request body must be valid JSON"})
		return false
	}
	return true
}

// authenticate verifies the bearer token and returns the customer ID.
func (c *AccountController) authenticate() (string, bool) {
	id, fail := gw.Authenticate(c.Ctx.Request.Context(), c.Ctx.Request.Header.Get("Authorization"))
	if fail != nil {
		c.Fail(fail)
		return "", false
	}
	return id, true
}

func (c *AccountController) finish(r *proxy.Reply, fail *proxy.Failure) {
	if fail != nil {
		c.Fail(fail)
		return
	}
	c.Reply(r)
}

// Register handles POST /v1/auth/register.
func (c *AccountController) Register() {
	var in proxy.RegisterRequest
	if !c.body(&in) {
		return
	}
	r, f := gw.Register(c.Ctx.Request.Context(), middleware.ClientIP(c.Ctx.Request), in)
	c.finish(r, f)
}

// Login handles POST /v1/auth/login.
func (c *AccountController) Login() {
	var in proxy.LoginRequest
	if !c.body(&in) {
		return
	}
	r, f := gw.Login(c.Ctx.Request.Context(), middleware.ClientIP(c.Ctx.Request), in)
	c.finish(r, f)
}

// Logout handles POST /v1/auth/logout.
func (c *AccountController) Logout() {
	if _, ok := c.authenticate(); !ok {
		return
	}
	token, _ := proxy.Token(c.Ctx.Request.Header.Get("Authorization"))
	r, f := gw.Logout(c.Ctx.Request.Context(), token)
	c.finish(r, f)
}

// Me handles GET /v1/me.
func (c *AccountController) Me() {
	id, ok := c.authenticate()
	if !ok {
		return
	}
	r, f := gw.Me(c.Ctx.Request.Context(), id)
	c.finish(r, f)
}

// Lookup handles POST /v1/customers/lookup {"Phone": "..."}.
func (c *AccountController) Lookup() {
	id, ok := c.authenticate()
	if !ok {
		return
	}
	var in struct{ Phone string }
	if !c.body(&in) {
		return
	}
	r, f := gw.Lookup(c.Ctx.Request.Context(), id, in.Phone)
	c.finish(r, f)
}
