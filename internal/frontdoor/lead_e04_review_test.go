package frontdoor

import (
	"context"
	"github.com/drost-ai/sentry/internal/emergency"
	"path/filepath"
	"testing"
)

func TestLeadE04RetirementReportsPersistenceFailure(t *testing.T) {
	gw := fakeGateway(t)
	h := newHarness(t, "none", gw.Addr().String())
	id := emergency.NewRestorationID()
	if _, err := h.srv.Activate(context.Background(), h.activation(1, id, nil)); err != nil {
		t.Fatal(err)
	}
	durablePath := h.srv.statePath
	h.srv.statePath = filepath.Join(h.dir, "missing-state-directory", "state.json")
	receipt, err := h.srv.Retire(h.retirement(1, id))
	saved, readErr := loadState(durablePath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if err == nil {
		t.Fatalf("retirement reported success despite unavailable storage: receipt_present=%v durable_activation_present=%v retired_through=%d", receipt != "", saved.Active != "", saved.RetiredThrough)
	}
}
