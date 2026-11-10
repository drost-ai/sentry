package retention_test

import (
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// The remote collector may be unavailable longer than the group-history
// horizon. Physical native collection must not erase the authority it needs.
func TestSealedGroupHistoryWaitsForDelayedRemoteCollection(t *testing.T) {
	e := newEnv(t)
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 16, MaxProtectedBytes: 16 << 20, CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	e.apply(e.spec(time.Minute, time.Minute))
	b, epoch, ids := costSensors(t, e, 2)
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
	seg := e.segmentOf(ids[0])
	if seg == nil || seg.MemberIndex != 2 || seg.NativeMembers != 2 {
		t.Fatal("fixture did not publish sealed native membership", seg)
	}
	var group string
	if err := e.st.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err == nil && (g == nil || !g.SealedCustody()) {
			t.Fatal("fixture is not sealed-v1", g)
		}
		if err == nil {
			group = g.ID
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Settle(b, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: epoch, SettledThrough: 2, RestoreIncarnation: e.st.Incarnation(), IdempotencyKey: "delayed-native-history"}); err != nil {
		t.Fatal(err)
	}
	e.advance(65 * time.Second)
	if err := e.st.Update(func(tx *store.Tx) error {
		out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		if err == nil && (out.Raw != 2 || out.Derived != 2) {
			t.Fatal("fixture did not retire both phases", out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []bool{true, false} {
		if err := e.st.CollectEvidenceGroup(ctx, group, raw, func(*store.Tx) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	// Deliberately run no remote deletion. Close/anchor the journal, then let
	// its real horizon pass so it cannot mask the missing resource fence.
	for range 8 {
		if err := e.st.Update(func(tx *store.Tx) error { return tx.MaintainJournal(64) }); err != nil {
			t.Fatal(err)
		}
		e.advance(11 * time.Second)
	}
	e.advance(11 * time.Minute)
	for range 8 {
		if err := e.st.Update(func(tx *store.Tx) error { return tx.MaintainJournal(64) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroup(group)
		if err != nil {
			return err
		}
		_, floor := tx.Head()
		if g == nil || !g.RawCollected || !g.DerivedCollected || floor < g.LastEvent || e.now().Before(g.DerivedRetiredAt.Add(600*time.Second)) {
			t.Fatal("non-resource history precondition not reached", g, floor)
		}
		done, err := tx.RetireGroupHistory(group, func(*store.Tx) error { return nil })
		if done {
			t.Fatal("group history disappeared while its native remote reference still needs retirement authority")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.reopen()
	if err := e.st.View(func(tx *store.Tx) error {
		count, ready, exceptions, err := tx.GroupSegmentEligibility(seg.ID)
		if err == nil && (count != 2 || !ready || len(exceptions) != 0) {
			t.Fatal("delayed native resource lost exact eligibility after reopen", count, ready, exceptions)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		return work.Enqueue(tx, retention.Queue, work.LaneBulk, "s:"+seg.ID, e.now(), nil)
	}); err != nil {
		t.Fatal(err)
	}
	e.run()
	for _, object := range []struct{ key, version string }{{seg.ObjectKey, seg.VersionID}, {seg.ManifestKey, seg.ManifestVer}} {
		if _, err := e.reader.Head(ctx, object.key, object.version); !errors.Is(err, objstore.ErrNotFound) {
			t.Fatal("resumed real collector did not delete the exact retired version", err)
		}
	}
	// Remote outcome history has its own horizon. Both it and the pinned group
	// must eventually disappear when actual resource cleanup has completed.
	e.advance(11 * time.Minute)
	for range 12 {
		resourceStep(t, e)
		e.advance(time.Second)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroup(group)
		if err != nil {
			return err
		}
		header, err := archive.GetSegment(tx, seg.ID)
		if err != nil {
			return err
		}
		count, _, _, err := tx.GroupSegmentEligibility(seg.ID)
		if err == nil && (g != nil || header != nil || count != 0) {
			t.Fatal("completed resource left group, segment header or references", g, header, count)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
