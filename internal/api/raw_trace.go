package api

import "time"

// RawReadSpan is an opt-in diagnostic marker with fixed stage/route labels and
// an opaque request ID. It contains no evidence, principal, tokens or bytes.
// A zero End marks admission to the stage; the matching end observes request
// cancellation even when an existing internal operation has not honored it.
type RawReadSpan struct {
	RequestID string    `json:"request_id"`
	Route     string    `json:"route"`
	Stage     string    `json:"stage"`
	Start     time.Time `json:"start"`
	End       time.Time `json:"end,omitempty"`
	Failed    bool      `json:"failed,omitempty"`
	Cancelled bool      `json:"request_cancelled,omitempty"`
}

// SetRawReadObserver is an in-process qualification hook, set before Serve.
// It adds no HTTP listener or customer configuration; nil is the default.
// The observer must be bounded, thread-safe and must not open a transaction.
func (s *Server) SetRawReadObserver(observer func(RawReadSpan)) { s.rawReadObserver = observer }
func (s *Server) rawReadStage(c *Call, stage string) func(error) {
	if s.rawReadObserver == nil {
		return func(error) {}
	}
	observer := s.rawReadObserver
	span := RawReadSpan{RequestID: c.RequestID, Route: c.Route.ID, Stage: stage, Start: time.Now()}
	observer(span)
	return func(err error) {
		span.End = time.Now()
		span.Failed = err != nil
		span.Cancelled = c.Request.Context().Err() != nil
		observer(span)
	}
}
