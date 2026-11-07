package capture

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// A live request-body publisher builds open records concurrently with response
// writes. Both the count and its no-body decision must use one locked snapshot.
func TestOpenRecordResponseTerminationUsesCapturedCount(t *testing.T) {
	resp := &responseTap{status: http.StatusOK, header: http.Header{}}
	stop := make(chan struct{})
	started := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		close(started)
		for {
			select {
			case <-stop:
				return
			default:
			}
			resp.mu.Lock()
			resp.received = 1 - resp.received
			resp.mu.Unlock()
		}
	}()
	<-started
	defer func() { close(stop); wg.Wait() }()
	m := new(Middleware)
	req := httptest.NewRequest("GET", "http://example.test/", nil)
	tap := new(bodyTap)
	state := &txState{origin: contract.OriginUpstream}
	for i := 0; i < 20000; i++ {
		rec := m.buildRecord(req, peer{}, http.Header{}, time.Now(), 0, false, tap, endNoBody, false, resp, state, Decision{}, nil, contract.PathResult{}, contract.QueryResult{}, false, contract.DispositionForwarded)
		b := rec.HTTP.Response.Body
		if (b.Received == 0) != (b.Termination == contract.TermNoBody) {
			t.Fatalf("response count and termination came from different snapshots: %+v", b)
		}
	}
}
