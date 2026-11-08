package api

import (
	"context"
	"errors"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestRawReadObserverPairsStagesAndObservesCancellation(t *testing.T) {
	var mu sync.Mutex
	var spans []RawReadSpan
	s := &Server{}
	s.SetRawReadObserver(func(span RawReadSpan) { mu.Lock(); defer mu.Unlock(); spans = append(spans, span) })
	ctx, cancel := context.WithCancel(context.Background())
	c := &Call{RequestID: "rq_fixture", Route: contract.Route{ID: "readRawBody"}, Request: httptest.NewRequest("GET", "/", nil).WithContext(ctx)}
	finish := s.rawReadStage(c, "authorization_and_audit")
	cancel()
	finish(errors.New("stopped"))
	if len(spans) != 2 || !spans[0].End.IsZero() || spans[1].End.Before(spans[1].Start) || !spans[1].Failed || !spans[1].Cancelled || spans[0].RequestID != spans[1].RequestID {
		t.Fatal(spans)
	}
}
