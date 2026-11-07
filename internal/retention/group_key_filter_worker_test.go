package retention_test

import (
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func TestGroupKeyCertifierRediscoversAfterRestartAndFencesOldWorker(t *testing.T) {
	for _, scenario := range []string{"restart", "takeover"} {
		t.Run(scenario, func(t *testing.T) {
			e := newEnv(t)
			enableResourceHistory(t, e)
			_, _, ids := costSensors(t, e, 1)
			e.advance(2 * time.Second)
			for range 2 {
				if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.SealEvidenceGroups(16); return err }); err != nil {
					t.Fatal(err)
				}
			}
			if err := e.st.EnableGroupKeyRouting(); err != nil {
				t.Fatal(err)
			}
			lease, err := work.Acquire(e.st, "group-key-filters", "old-worker", time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "restart" {
				e.reopen()
				if err := e.st.EnableGroupKeyRouting(); err != nil {
					t.Fatal(err)
				}
			} else {
				e.advance(2 * time.Minute)
			}
			replacement, err := work.Acquire(e.st, "group-key-filters", "replacement-worker", time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.ret.GroupKeyFilterStep(ctx, lease, ""); err == nil {
				t.Fatal("discarded worker published a certificate")
			}
			if stats := e.st.GroupKeyRoutingStatistics(); stats.Published != 0 {
				t.Fatal("discarded worker changed committed certification", stats)
			}
			if _, err := e.ret.GroupKeyFilterStep(ctx, replacement, ""); err != nil {
				t.Fatal(err)
			}
			if stats := e.st.GroupKeyRoutingStatistics(); stats.Published != 1 {
				t.Fatal("startup discovery lost uncertified work", stats)
			}
			if err := e.st.View(func(tx *store.Tx) error {
				facts, err := tx.RecordFacts(ids[0])
				if !facts.Found || !strings.HasPrefix(facts.Group, "eg_") {
					t.Fatal("certifier changed retained evidence", facts)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
