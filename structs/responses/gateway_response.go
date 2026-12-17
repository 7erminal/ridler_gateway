package responses

import "encoding/json"

// Envelope is the shape EVERY response from the gateway to the app has,
// whether it was produced by the gateway or translated from an upstream
// service:
//
//	Success        true for 2xx, false otherwise
//	StatusMessage  human-readable message
//	Result         the upstream's Result, untouched (null on errors)
//
// The remaining fields are additive and omitted when empty:
//
//	ErrorCode   stable machine-readable code on failures, e.g. "insufficient_funds"
//	RequestId   the request ID on failures, so a user can quote it to support
//	NextCursor  paging cursor for list endpoints (passed through from upstream)
//
// Result is a json.RawMessage on purpose: the gateway never interprets or
// rewrites upstream data, it only re-wraps it.
type Envelope struct {
	Success       bool
	StatusMessage string
	Result        json.RawMessage
	ErrorCode     string `json:",omitempty"`
	RequestId     string `json:",omitempty"`
	NextCursor    string `json:",omitempty"`
}

// NewErrorEnvelope builds the body for an error the gateway itself produced.
func NewErrorEnvelope(code, message, requestID string) *Envelope {
	return &Envelope{
		Success:       false,
		StatusMessage: message,
		Result:        json.RawMessage("null"),
		ErrorCode:     code,
		RequestId:     requestID,
	}
}

// HealthResponse is the body of GET /health.
type HealthResponse struct {
	Success       bool
	StatusMessage string
	Result        *Health
}

type Health struct {
	Service string
	Status  string
}
