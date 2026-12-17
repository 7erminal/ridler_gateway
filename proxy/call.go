package proxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"time"

	"riddlers_gateway_service/middleware"
	"riddlers_gateway_service/observability"
)

// rawReply is an upstream answer before any translation.
type rawReply struct {
	Status int
	Header http.Header
	Body   []byte
}

// call makes ONE request to a named upstream. It is the only place the gateway
// talks to a backend, so timeouts, error classification, logging and the
// access-log upstream fields are handled once.
//
// header must already be filtered (the callers build it from allow-lists); the
// trace IDs are added by the HTTP transport from ctx.
func (g *Gateway) call(ctx context.Context, name, method, path, rawQuery string, header http.Header, body []byte) (*rawReply, *Failure) {
	up, ok := g.upstreams[name]
	if !ok {
		observability.Error(ctx, "unknown_upstream", "upstream", name)
		return nil, &Failure{Status: http.StatusInternalServerError, Code: "internal_error", Message: "internal server error"}
	}
	target := url.URL{Scheme: up.base.Scheme, Host: up.base.Host, Path: path, RawQuery: rawQuery}

	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	cctx, cancel := context.WithTimeout(ctx, up.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, method, target.String(), rdr)
	if err != nil {
		return nil, &Failure{Status: http.StatusInternalServerError, Code: "internal_error", Message: "internal server error"}
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}
	req.Header.Set("User-Agent", "riddlers-gateway")

	start := time.Now()
	resp, err := g.client.Do(req)
	if err != nil {
		class := observability.ErrorType(err)
		middleware.RecordUpstream(ctx, name, 0, time.Since(start), class)
		if class == "canceled" && ctx.Err() != nil {
			observability.Info(ctx, "client_went_away", "upstream", name)
			return nil, &Failure{Status: 499, Code: "client_closed_request", Message: "client closed the request"}
		}
		observability.Warn(ctx, "upstream_failed", "upstream", name, "error_type", class)
		if class == "timeout" {
			return nil, &Failure{Status: http.StatusGatewayTimeout, Code: "upstream_timeout", Message: "the service took too long to respond"}
		}
		return nil, &Failure{Status: http.StatusBadGateway, Code: "upstream_unavailable", Message: "the service is unavailable"}
	}
	defer resp.Body.Close()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, g.cfg.MaxResponseBytes+1))
	middleware.RecordUpstream(ctx, name, resp.StatusCode, time.Since(start), "")
	if readErr != nil {
		class := observability.ErrorType(readErr)
		observability.Warn(ctx, "upstream_failed", "upstream", name, "error_type", class, "phase", "read_body")
		if class == "timeout" {
			return nil, &Failure{Status: http.StatusGatewayTimeout, Code: "upstream_timeout", Message: "the service took too long to respond"}
		}
		return nil, &Failure{Status: http.StatusBadGateway, Code: "upstream_unavailable", Message: "the service is unavailable"}
	}
	if int64(len(raw)) > g.cfg.MaxResponseBytes {
		observability.Warn(ctx, "upstream_bad_response", "upstream", name, "reason", "too_large")
		return nil, &Failure{Status: http.StatusBadGateway, Code: "upstream_bad_response", Message: "the service returned an unexpected response"}
	}
	if resp.StatusCode >= 500 {
		observability.Warn(ctx, "upstream_error_status", "upstream", name, "upstream_status", resp.StatusCode)
	}
	return &rawReply{Status: resp.StatusCode, Header: resp.Header, Body: raw}, nil
}
