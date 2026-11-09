package retention_test

import (
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/store"
)

func TestGroupHealthReportsCustodyDebtAndPausedPolicy(t *testing.T) {
	e := newEnv(t)
	if e.ret.GroupHealth() != nil {
		t.Fatal("legacy installation advertised grouping")
	}
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{BucketSeconds: 1, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 256, MaxRecords: 10000, MaxSources: 32, MaxProtectedRecords: 100, MaxProtectedBytes: 16 << 20}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	e.apply(e.spec(time.Minute, time.Minute))
	groups := admittedFixtureGroups(t, e, 65)
	sealed := e.now().Add(-2 * time.Minute)
	if err := e.st.Update(func(tx *store.Tx) error {
		for _, original := range groups {
			g := original
			g.Closed = true
			g.SealedAt = &sealed
			g.Count = 10
			g.PendingCustody = 10
			if err := tx.Put("evidence_groups", g.ID, g); err != nil {
				return err
			}
			for _, id := range []string{g.RawID(), g.DerivedID()} {
				if err := tx.CreateCatalogGroup(id); err != nil {
					return err
				}
				// Deliberately not a readable evidence payload: health must use
				// summaries/slot headers, never scan or decrypt ordinary members.
				restore, err := tx.RouteGroup(id, "sensor_index")
				if err != nil {
					return err
				}
				err = tx.PutRaw("sensor_index", id, []byte("health fixture, not evidence"))
				restore()
				if err != nil {
					return err
				}
			}
			if err := tx.ScheduleEvidenceGroup(g.ID, e.now()); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h := e.ret.GroupHealth()
	if h == nil || h.Status != "degraded" || !strings.Contains(h.Detail, "sampled 64 earliest groups") || !strings.Contains(h.Detail, "custody 64") || !strings.Contains(h.Detail, "native slots 195/256") {
		t.Fatalf("custody debt hidden or unbounded: %+v", h)
	}
	spec := e.spec(time.Minute, time.Minute)
	spec.Enabled = false
	e.apply(spec)
	h = e.ret.GroupHealth()
	if h == nil || h.Status != "ok" || !strings.Contains(h.Detail, "policy paused 64") {
		t.Fatalf("intentional paused policy misstated: %+v", h)
	}
}
