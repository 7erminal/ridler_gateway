package proxy

import (
	"encoding/json"
	"net/http"
)

// The authentication and customer services answer in an older style:
//
//	HTTP 200 with {"StatusCode": <business code>, "StatusDesc": "...", "Result": ...}
//
// and, for crashes and framework errors, {"error":{"code","message","request_id"}}
// with a 4xx/5xx HTTP status. This file reads both and turns the business
// codes into proper HTTP statuses for the app.
//
// Business codes seen in those services:
//
//	200 success            605 invalid token / credentials     606 bad input
//	607 duplicate/inactive 608 lookup or save failed           609 partial failure
//	703 validation error   708 not found                       301/302 internal failure
type legacyReply struct {
	StatusCode int
	StatusDesc string
	Result     json.RawMessage
}

// parseLegacy reads a legacy-style answer. ok is false when the body is not
// one (HTML, an {"error":...} object, empty) or the HTTP status is 5xx.
func parseLegacy(rep *rawReply) (legacyReply, bool) {
	var out legacyReply
	if rep.Status >= 500 {
		return out, false
	}
	var probe struct {
		StatusCode *int
		StatusDesc string
		Result     json.RawMessage
	}
	if err := json.Unmarshal(rep.Body, &probe); err != nil || probe.StatusCode == nil {
		return out, false
	}
	return legacyReply{StatusCode: *probe.StatusCode, StatusDesc: probe.StatusDesc, Result: probe.Result}, true
}

// legacyOK reports a successful business code.
func legacyOK(code int) bool { return code == 200 || code == 201 }

// httpStatusFor maps a failed business code to the HTTP status the app sees.
func httpStatusFor(code int) int {
	switch code {
	case 605:
		return http.StatusUnauthorized
	case 607:
		return http.StatusConflict
	case 708, 404:
		return http.StatusNotFound
	case 606, 703, 400:
		return http.StatusBadRequest
	case 401:
		return http.StatusUnauthorized
	case 403:
		return http.StatusForbidden
	}
	if code >= 400 && code < 500 {
		return code
	}
	return http.StatusBadGateway
}
