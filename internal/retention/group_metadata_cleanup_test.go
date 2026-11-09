package retention_test

import (
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// Metadata-only incident owners survive sparse extraction and both ordinary
// cleanup workers, without retaining raw. Restart must retain the same fence.
func TestExtractedNativeMetadataSurvivesBothCleanupWorkersAndOwnerRelease(t *testing.T) {
	e := newEnv(t)
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 16, MaxProtectedBytes: 16 << 20, CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	e.apply(e.spec(time.Minute, time.Minute))
	b, epoch, ids := costSensors(t, e, 2)
	id := ids[0]
	var group string
	if err := e.st.Update(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		group = g.ID
		for _, owner := range []string{"first", "second"} {
			if err := tx.ProtectGroupEvidence(id, "incident", owner, false); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.archiveAll()
	lease, err := work.Acquire(e.st, archive.LeaseName, "archiver-test", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	e.advance(65 * time.Second)
	retired := false
	for range 5 {
		if err := e.st.Update(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
			retired = err == nil && out.Raw == 2
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if retired {
			break
		}
	}
	if !retired {
		t.Fatal("raw group did not retire")
	}
	// Exercise ordinary cleanup while the native derived slot still exists.
	// A deleted detached custody row must not be masked by falling back to the
	// original native projection; that would poison detector batch reads.
	e.run()
	if _, found, err := e.st.SensorObservation(id); err != nil || !found {
		t.Fatal("cleanup before native derived collection poisoned cited projection", found, err)
	}
	if _, err := e.st.Settle(b, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: epoch, SettledThrough: 2, RestoreIncarnation: e.st.Incarnation(), IdempotencyKey: "metadata-protection-settle"}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		_, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []bool{true, false} {
		if err := e.st.CollectEvidenceGroup(ctx, group, raw, func(*store.Tx) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	e.reopen()
	m := metadataService(t, e, 60)
	check := func(stage string) {
		t.Helper()
		e.advance(2 * time.Minute)
		e.run()
		metadataSteps(t, m, 8)
		if _, _, err := e.st.RawSensorRecord(id); !errors.Is(err, store.ErrExpired) {
			t.Fatalf("%s: metadata citation retained raw: %v", stage, err)
		}
		if _, found, err := e.st.SensorObservation(id); err != nil || !found {
			t.Fatalf("%s: cited projection lost: %v %v", stage, found, err)
		}
		if err := e.st.View(func(tx *store.Tx) error {
			c, err := archive.GetCustody(tx, id)
			if err == nil && c == nil {
				t.Fatal(stage, "cited custody lost")
			}
			return err
		}); err != nil {
			t.Fatal(stage, err)
		}
	}
	check("two owners after restart")
	if err := e.st.Update(func(tx *store.Tx) error { return tx.ReleaseGroupEvidence(id, "incident", "first") }); err != nil {
		t.Fatal(err)
	}
	check("one owner remains")
	if err := e.st.Update(func(tx *store.Tx) error { return tx.ReleaseGroupEvidence(id, "incident", "second") }); err != nil {
		t.Fatal(err)
	}
	e.advance(2 * time.Minute)
	e.run()
	metadataSteps(t, m, 8)
	if _, found, err := e.st.SensorObservation(id); err != nil || found {
		t.Fatal("final owner release did not permit derived cleanup", found, err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		c, err := archive.GetCustody(tx, id)
		if err != nil {
			return err
		}
		if c != nil {
			t.Fatal("final owner release retained custody")
		}
		held, err := tx.GroupNeedsMetadata(id)
		if err == nil && held {
			t.Fatal("final release retained protection reference")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
