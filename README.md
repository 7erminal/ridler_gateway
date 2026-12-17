# riddlers_gateway_service

API gateway for the Flutter app. It checks the customer's bearer token with the
authentication service, forwards the call to the wallet service, and answers the
app in the standard shape:

    { "Success": bool, "StatusMessage": "...", "Result": <untouched upstream Result> }

Failures add `ErrorCode` and `RequestId`; list endpoints add `NextCursor`.
HTTP status codes are passed through (gateway-made errors: 401, 404, 405, 413,
499, 502, 503, 504).

## Run

    go mod tidy
    # wallet service must NOT use 8080 (the gateway does): run it on 8081
    go run .

Config is in `conf/app.conf` (service URLs, timeouts, sign-up defaults, throttling, `loglevel`).
Env vars `WALLET_SERVICE_URL`, `AUTH_SERVICE_URL`, `CUSTOMER_SERVICE_URL`, `LOG_LEVEL` override it.

**Check before the first sign-up:** `signupcategory`, `signupbranch` and `signupaddedby` must be IDs that
exist in the customer service database, and `signupdob` is a placeholder (that service requires a date
of birth the app does not collect).

## Routes

| App path | Goes to | Auth |
|---|---|---|
| `/v1/wallets`, `/v1/wallets/*` | wallet service | customer bearer token |
| `/v1/invitations`, `/v1/invitations/*` | wallet service | customer bearer token |
| `/v1/funding-sources`, `/v1/funding-sources/*` | wallet service | customer bearer token |
| `POST /v1/auth/register` `{Name, Phone, Pin, Email?}` | customer service + auth service | none (throttled per IP) |
| `POST /v1/auth/login` `{Phone, Pin}` | auth service (+ customer profile) | none (throttled per phone and IP) |
| `POST /v1/auth/logout` | auth service | bearer token |
| `GET /v1/me` | customer service | bearer token |
| `POST /v1/customers/lookup` `{Phone}` | customer service (returns CustomerId + first name only) | bearer token |
| `/health` | gateway | none |

Add a service: add an `Upstream` and `Route` in `main.go` `loadConfig`, and nothing else.

## Security rules enforced here

* The app's `Authorization` token is verified via `POST {auth}/v1/auth/customer-token/verify`; the wallet receives only the verified `X-Customer-Id`.
* Phone number and PIN are the customer's username and password in the auth service. A 4-digit PIN has only 10,000 combinations, so failed sign-ins are counted per phone number (5) and per client IP (20) for 15 minutes; after that the gateway answers 429 without calling the auth service. The counters live in this process's memory.
* Customer IDs must be numeric. The auth service's refresh endpoint puts the customer *number* ("CUST000012") in the token instead; the gateway refuses such tokens, and the gateway has no refresh route. When an access token expires (1 hour) the app asks for the PIN again.
* Only these app headers reach upstreams: `Content-Type`, `Accept`, `Idempotency-Key`, `If-Match` (plus the three trace IDs and the verified `X-Customer-Id`). Everything else (Authorization, Cookie, X-Forwarded-*, X-Real-IP, X-Internal-*, a client-sent X-Customer-Id) is dropped.
* Only `ETag`, `Idempotent-Replayed`, `Retry-After` come back from upstreams; the gateway sets `X-Request-Id` / `X-Trace-Id` itself, once.
* Paths with `..`, `.`, `//`, `%`, backslashes or control characters are rejected (404). Bodies over 128 KiB get 413.
* Successful token checks are cached in memory for `authcachettl` (default 30s; `0` disables). A revoked token can therefore work for up to that long. Failures are never cached, and only a hash of the token is kept as the key.
* No retries: one upstream call per request.

## Tracing and logging

`observability/` is written to be lifted into a shared module (see the hand-off notes).
Inbound `X-Session-Id`, `X-Trace-Id`, `X-Request-Id` are validated (8-64 chars of `[A-Za-z0-9_-]`, one value only);
invalid ones are discarded without being logged. Missing request ID becomes a UUID, missing trace ID becomes the request ID.
Every log line is JSON with `service`, `session_id`, `trace_id`, `request_id`. One `http_request` line per request
(also for panics, timeouts, 401s and 404s). Tokens, customer IDs, bodies and query values are never logged.

## Tests

    go test -race ./tests
