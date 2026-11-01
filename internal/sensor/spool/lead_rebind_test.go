package spool

// Regression test from the lead's second KS-19 review (product-planning
// reviews/KS-19-ee95d1d.md, KSL2-02), kept as written there.

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

// Rebinding is a normal reinstall/configuration operation. This fixture
// uses only a temporary local spool and does not contact any service.
func TestLeadRebindLossNoticeSurvivesRestartBeforePublication(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openWith(t, dir, map[string]string{"shop": "sn-old"})
	if _, err := s.Commit([]*contract.SensorRecord{exec("shop", "benign-marker")}, nil); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s = openWith(t, dir, map[string]string{"shop": "sn-new"})
	if got := s.Settled()["shop"].Total(); got != 1 {
		t.Fatalf("fixture settled %d, want 1", got)
	}
	s.Close() // stop before the agent can turn the notice into a gap record

	s = openWith(t, dir, map[string]string{"shop": "sn-new"})
	defer s.Close()
	pending, err := s.PendingWindow("shop", 10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	durableGap := false
	for _, p := range pending {
		var rec contract.SensorRecord
		if err := json.Unmarshal(p.Record, &rec); err != nil {
			t.Fatal(err)
		}
		if rec.Gap != nil && rec.Gap.CountKnown && rec.Gap.Count >= 1 {
			durableGap = true
		}
	}
	if s.Settled()["shop"].Total() == 0 && !durableGap {
		t.Fatalf("restart lost the unpublished target/plane loss notice; only rejected counter %d remains", s.Stats().Rejected)
	}
}
