package observability

import "context"

// Keys used when IDs travel in queue/outbox message metadata.
const (
	CarrierSessionID = "session_id"
	CarrierTraceID   = "trace_id"
	CarrierRequestID = "request_id"
)

// ToMap returns the IDs as message metadata. Put the result in the outbox
// event / queue message headers when a request creates background work.
func (ids IDs) ToMap() map[string]string {
	m := map[string]string{
		CarrierTraceID:   ids.TraceID,
		CarrierRequestID: ids.RequestID,
	}
	if ids.SessionID != "" {
		m[CarrierSessionID] = ids.SessionID
	}
	return m
}

// FromMap restores IDs from message metadata. Values are sanitized again,
// because metadata is data from outside this process. If the message carries
// no usable request ID (for example, work created by a scheduler), a fresh one
// is generated.
func FromMap(m map[string]string) IDs {
	return NewIDs(m[CarrierSessionID], m[CarrierTraceID], m[CarrierRequestID])
}

// ContextFromMap is what a queue consumer or background worker calls before
// handling a message, so its log lines carry the originating request's IDs.
func ContextFromMap(ctx context.Context, m map[string]string) context.Context {
	return WithIDs(ctx, FromMap(m))
}
