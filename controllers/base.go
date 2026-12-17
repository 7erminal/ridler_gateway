// Package controllers holds the Beego controllers. They are thin: parse the
// request, call the proxy package, write the Success/StatusMessage/Result
// envelope.
package controllers

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/beego/beego/v2/server/web"

	"riddlers_gateway_service/observability"
	"riddlers_gateway_service/proxy"
	"riddlers_gateway_service/structs/responses"
)

// BaseController gives every controller the same JSON writers.
type BaseController struct {
	web.Controller
}

// Fail writes a gateway-generated error in the app's envelope shape.
func (c *BaseController) Fail(f *proxy.Failure) {
	env := responses.NewErrorEnvelope(f.Code, f.Message, observability.RequestIDFrom(c.Ctx.Request.Context()))
	var extra http.Header
	if f.RetryAfter > 0 {
		extra = http.Header{"Retry-After": {strconv.Itoa(f.RetryAfter)}}
	}
	c.write(f.Status, extra, env)
}

// Reply writes a translated upstream answer.
func (c *BaseController) Reply(r *proxy.Reply) {
	c.write(r.Status, r.Header, &r.Envelope)
}

func (c *BaseController) write(status int, extra http.Header, body *responses.Envelope) {
	w := c.Ctx.ResponseWriter
	for k, vs := range extra {
		w.Header().Del(k)
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	b, err := json.Marshal(body)
	if err != nil { // Result is validated JSON, so this should never happen
		status = http.StatusInternalServerError
		b = []byte(`{"Success":false,"StatusMessage":"internal server error","Result":null,"ErrorCode":"internal_error"}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
