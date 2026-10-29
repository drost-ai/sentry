package frontdoor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/emergency"
)

// The read hook is review-only scheduling instrumentation. It pauses
// file reading after the handler has selected its publication boundary.
func TestLeadAuditReadKeepsItsCommittedBoundary(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	id := emergency.NewRestorationID()
	if _, err := h.srv.Activate(context.Background(), h.activation(1, id, nil)); err != nil {
		t.Fatal(err)
	}
	originalRead := readAudit
	reached := make(chan struct{})
	proceed := make(chan struct{})
	readAudit = func(path string, after uint64, limit int, upTo uint64) ([]json.RawMessage, uint64, error) {
		close(reached)
		<-proceed
		return originalRead(path, after, limit, upTo)
	}
	defer func() { readAudit = originalRead }()
	type result struct {
		body map[string]any
		err  error
	}
	done := make(chan result, 1)
	go func() {
		res, err := http.Get("http://" + h.srv.ControlAddr().String() + "/v1/audit?after_seq=0")
		if err != nil {
			done <- result{err: err}
			return
		}
		defer res.Body.Close()
		var body map[string]any
		err = json.NewDecoder(res.Body).Decode(&body)
		done <- result{body: body, err: err}
	}()
	<-reached
	restore := failWrites(t, true, false)
	defer restore()
	_, retireErr := h.srv.Retire(h.retirement(1, id))
	close(proceed)
	got := <-done
	if !errors.Is(retireErr, ErrPending) {
		t.Fatalf("expected pending retirement: %v", retireErr)
	}
	if got.err != nil {
		t.Fatal(got.err)
	}
	for _, line := range got.body["lines"].([]any) {
		if strings.Contains(line.(string), "\"kind\":\"closure\"") {
			t.Fatalf("audit reader published a pending closure after choosing its boundary: state_pending=%v", got.body["state_pending"])
		}
	}
}
