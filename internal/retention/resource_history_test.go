package retention_test

import (
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func enableResourceHistory(t *testing.T, e *env) store.GroupRetention {
	t.Helper()
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{BucketSeconds: 1, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 2, Slots: 256, MaxRecords: 10000, MaxSources: 32, MaxProtectedRecords: 100, MaxProtectedBytes: 16 << 20}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestResourceHistoryWaitsForCompleteLegacyBackfill(t *testing.T) {
	e := newEnv(t)
	enableResourceHistory(t, e)
	id := e.commit("/source", []byte("expired source"))
	e.archiveAll()
	seg := e.segmentOf(id)
	e.apply(e.spec(time.Minute, time.Minute))
	e.advance(2 * time.Minute)
	e.run()
	e.advance(3 * time.Second)
	var ids []string
	if err := e.st.Update(func(tx *store.Tx) error {
		for i := uint64(1); i <= 65; i++ {
			key := (contract.EvidenceIdentity{Installation: inst, Target: e.binding.Target, Producer: "old-producer", Epoch: e.epoch, Sequence: i}).EvidenceID()
			ids = append(ids, key)
			c := archive.Custody{EvidenceID: key, Target: e.binding.Target, State: contract.ArchiveCommitted, SegmentID: seg.ID, VersionID: seg.VersionID}
			if err := tx.Put("custody", key, c); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		resourceStep(t, e)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		n, err := archive.LegacyReferences(tx, seg.ID)
		if n != 65 {
			t.Fatal("backfill lost or duplicated references", n)
		}
		header, err := archive.GetSegment(tx, seg.ID)
		if header == nil {
			t.Fatal("metadata retired before dependencies backfilled")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		for _, key := range ids {
			if err := archive.DeleteCustody(tx, key); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(31 * time.Second)
	resourceStep(t, e)
	if err := e.st.View(func(tx *store.Tx) error {
		header, err := archive.GetSegment(tx, seg.ID)
		if header != nil {
			t.Fatal("final backfilled references not released")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func resourceStep(t *testing.T, e *env) {
	t.Helper()
	lease, err := work.Acquire(e.st, "group-retention", "resource-test", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ret.GroupStep(ctx, lease, ""); err != nil {
		t.Fatal(err)
	}
}

func TestResourceHistoryRetiresOnlyAfterCurrentHorizon(t *testing.T) {
	e := newEnv(t)
	cfg := enableResourceHistory(t, e)
	id := e.commit("/ordinary", []byte("resource history bytes"))
	e.archiveAll()
	seg := e.segmentOf(id)
	e.apply(e.spec(time.Minute, time.Minute))
	e.advance(2 * time.Minute)
	e.run()
	intent, err := e.ret.GetIntent(retention.KindSegment, seg.ID)
	if err != nil || intent == nil || intent.State != "done" {
		t.Fatal("physical resource not completed", intent, err)
	}
	resourceStep(t, e)
	e.advance(3 * time.Second)
	cfg.HistorySeconds = 30
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	resourceStep(t, e)
	if err := e.st.View(func(tx *store.Tx) error {
		got, err := archive.GetSegment(tx, seg.ID)
		if got == nil {
			t.Fatal("extended history ignored")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(31 * time.Second)
	resourceStep(t, e)
	if err := e.st.View(func(tx *store.Tx) error {
		got, err := archive.GetSegment(tx, seg.ID)
		if got != nil {
			t.Fatal("unreferenced expired metadata retained")
		}
		if tx.GetRaw("deletion_intent_of", "segment\x00"+seg.ID) != nil {
			t.Fatal("resource alias retained")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestResourceHistoryKeepsCurrentCustodyWithoutRecoveryScratch(t *testing.T) {
	e := newEnv(t)
	enableResourceHistory(t, e)
	id := e.commit("/derived-retained", []byte("retain derived proof"))
	e.archiveAll()
	seg := e.segmentOf(id)
	e.apply(e.spec(time.Minute, time.Hour))
	e.advance(2 * time.Minute)
	e.run()
	if c := e.segmentOf(id); c == nil {
		t.Fatal("test lost derived custody")
	}
	e.advance(3 * time.Second)
	resourceStep(t, e)
	if err := e.st.View(func(tx *store.Tx) error {
		got, err := archive.GetSegment(tx, seg.ID)
		if err != nil {
			return err
		}
		if got == nil || got.MetadataRetiredAt == nil || got.VersionID != seg.VersionID || got.Key != nil || len(got.Entries) != 0 || len(got.Parts) != 0 || got.UploadID != "" {
			t.Fatal("referenced header deleted or scratch retained", got)
		}
		problems, err := archive.ValidateIndexes(tx, 16)
		if len(problems) > 0 {
			t.Fatal("current proof no longer validates", problems)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Hour)
	e.run()
	e.advance(time.Minute)
	resourceStep(t, e)
	if err := e.st.View(func(tx *store.Tx) error {
		got, err := archive.GetSegment(tx, seg.ID)
		if got != nil {
			t.Fatal("released final dependency did not retire metadata")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
