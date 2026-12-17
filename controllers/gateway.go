package controllers

import (
	"net/http"

	"riddlers_gateway_service/observability"
	"riddlers_gateway_service/proxy"
)

// gw is set once at startup by SetGateway.
var gw *proxy.Gateway

// SetGateway wires the configured proxy into the controllers.
func SetGateway(g *proxy.Gateway) { gw = g }

// GatewayController forwards app requests to backend services.
type GatewayController struct {
	BaseController
}

// Proxy handles every proxied route (all methods).
func (c *GatewayController) Proxy() {
	r := c.Ctx.Request
	ctx := r.Context()

	route, fail := gw.Prepare(r.Method, r.URL.Path, r.URL.RawQuery, len(c.Ctx.Input.RequestBody))
	if fail != nil {
		observability.Info(ctx, "request_rejected", "reason", fail.Code)
		c.Fail(fail)
		return
	}

	customerID := ""
	if route.Authenticated {
		id, fail := gw.Authenticate(ctx, r.Header.Get("Authorization"))
		if fail != nil {
			c.Fail(fail)
			return
		}
		customerID = id
	}

	reply, fail := gw.Forward(ctx, route, proxy.Request{
		Method:     r.Method,
		Path:       r.URL.Path,
		RawQuery:   r.URL.RawQuery,
		Body:       c.Ctx.Input.RequestBody,
		Header:     r.Header,
		CustomerID: customerID,
	})
	if fail != nil {
		c.Fail(fail)
		return
	}
	c.Reply(reply)
}

// HealthController answers GET /health (no auth, no upstream calls).
type HealthController struct {
	BaseController
}

func (c *HealthController) Get() {
	b := []byte(`{"Success":true,"StatusMessage":"OK","Result":{"Service":"gateway","Status":"ok"}}`)
	w := c.Ctx.ResponseWriter
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}
