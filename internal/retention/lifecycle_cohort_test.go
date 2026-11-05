package retention_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

func lifecycleFixture(t *testing.T, n int) (*env, []string, *retention.Metadata) {
	t.Helper()
	e := newEnv(t)
	retention.EnableLifecycleCohortsForTest(e.ret)
	ids := make([]string, n)
	for i := range ids {
		ids[i] = e.commitInline(fmt.Sprintf("/cohort-life/%d", i), []byte("full captured bytes"))
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			_, yes, err := tx.RecordLifecycleReference(id)
			if err != nil {
				return err
			}
			if !yes {
				return errors.New("record did not enter cohort")
			}
		}
		return retention.CheckMetadata(tx)
	}); err != nil {
		t.Fatal(err)
	}
	settleAll(t, e)
	m := metadataService(t, e, 60)
	metadataSteps(t, m, 5)
	return e, ids, m
}
func TestLifecycleCohortPreservesLookupThenCompactsExactPhases(t *testing.T) {
	e, ids, m := lifecycleFixture(t, 8)
	originals := map[string][2]string{}
	for _, id := range ids {
		raw, err := e.ret.GetIntent(retention.KindRaw, id)
		if err != nil || raw == nil {
			t.Fatal(err)
		}
		derived, err := e.ret.GetIntent(retention.KindDerived, id)
		if err != nil || derived == nil {
			t.Fatal(err)
		}
		originals[id] = [2]string{raw.ID, derived.ID}
	}
	e.advance(59 * time.Second)
	metadataSteps(t, m, 6)
	for _, id := range ids {
		raw, err := e.ret.GetIntent(retention.KindRaw, id)
		if err != nil || raw == nil || raw.ID != originals[id][0] {
			t.Fatal("lookup expired early", err)
		}
	}
	e.advance(2 * time.Second)
	metadataSteps(t, m, 8)
	for _, id := range ids {
		if raw, err := e.ret.GetIntent(retention.KindRaw, id); err != nil || raw != nil {
			t.Fatal("compacted raw phase remained individually visible", err)
		}
		if derived, err := e.ret.GetIntent(retention.KindDerived, id); err != nil || derived != nil {
			t.Fatal("compacted derived phase remained individually visible", err)
		}
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
}
func TestLifecycleCohortUsesCurrentHorizonAndPreservesProtectedException(t *testing.T) {
	e, ids, m := lifecycleFixture(t, 4)
	cfg := m.Config()
	cfg.Outcomes.LookupSeconds = 3600
	extended := terminalService(t, e, cfg)
	e.advance(61 * time.Second)
	metadataSteps(t, extended, 6)
	if raw, err := e.ret.GetIntent(retention.KindRaw, ids[0]); err != nil || raw == nil {
		t.Fatal("extended horizon was ignored", err)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		return tx.ProtectEvidence("assessment", "keep-cohort-member", e.binding.Target, []string{ids[1]})
	}); err != nil {
		t.Fatal(err)
	}
	// Shortening back affects pending work only; it does not fabricate history.
	cfg.Outcomes.LookupSeconds = 60
	cfg.Tombstones.LookupSeconds = 60
	active := terminalService(t, e, cfg)
	metadataSteps(t, active, 12)
	if err := e.st.View(func(tx *store.Tx) error {
		for i, id := range ids {
			r, err := tx.MetadataRecord(id)
			if err != nil {
				return err
			}
			if r.Found != (i == 1) {
				return fmt.Errorf("wrong exception membership for %d: %v", i, r.Found)
			}
		}
		return retention.CheckMetadata(tx)
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := e.ret.GetIntent(retention.KindRaw, ids[1])
	if err != nil || raw == nil {
		t.Fatal("protected detailed outcome disappeared", err)
	}
	e.advance(4000 * time.Second)
	metadataSteps(t, active, 8)
	if raw2, err := e.ret.GetIntent(retention.KindRaw, ids[1]); err != nil || raw2 == nil || raw2.ID != raw.ID {
		t.Fatal("protected history aged out", err)
	}
}
func TestLifecycleCohortRepackRollsBackWithReceiptsAndCounts(t *testing.T) {
	e, ids, m := lifecycleFixture(t, 4)
	e.advance(61 * time.Second)
	before := map[string][]byte{}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			before[id] = append([]byte(nil), tx.GetRaw("records", id)...)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fault := errors.New("abort cohort metadata pass")
	m.BeforeCommit = func() error { return fault }
	if _, err := m.Step(); !errors.Is(err, fault) {
		t.Fatal("pass did not abort", err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			if string(tx.GetRaw("records", id)) != string(before[id]) {
				return errors.New("failed repack changed record locator")
			}
		}
		return retention.CheckMetadata(tx)
	}); err != nil {
		t.Fatal(err)
	}
	m.BeforeCommit = nil
	metadataSteps(t, m, 8)
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
}
func TestLifecycleCohortDoesNotReExposeCompactedHistoryAfterExtension(t *testing.T) {
	e, ids, m := lifecycleFixture(t, 2)
	e.advance(61 * time.Second)
	metadataSteps(t, m, 8)
	cfg := m.Config()
	cfg.Outcomes.LookupSeconds = 7200
	later := terminalService(t, e, cfg)
	metadataSteps(t, later, 6)
	for _, id := range ids {
		if got, err := e.ret.GetIntent(retention.KindRaw, id); err != nil || got != nil {
			t.Fatal("extended horizon resurrected detailed history", err)
		}
	}
	if err := e.st.View(func(tx *store.Tx) error {
		return tx.ForEach("record_lifecycle_cohorts", "", "", func(_ string, raw []byte) error {
			if len(raw) == 0 {
				return errors.New("empty cohort frame")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
}
func TestLifecycleCohortMixedLegacyCancelledHistory(t *testing.T) {
	e := newEnv(t)
	id := e.commitInline("/mixed-cancelled", []byte("body"))
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	once := false
	e.ret.Faults = &retention.Faults{BeforePlan: func() error {
		if !once {
			once = true
			spec := e.spec(time.Hour, time.Hour)
			spec.Enabled = false
			e.apply(spec)
		}
		return nil
	}}
	e.run()
	e.ret.Faults = nil
	prior, err := e.ret.GetIntent(retention.KindRaw, id)
	if err != nil || prior == nil || prior.State != contract.IntentCancelled {
		t.Fatalf("cancelled fixture %+v %v", prior, err)
	}
	e.apply(e.spec(time.Hour, time.Hour))
	retention.EnableLifecycleCohortsForTest(e.ret)
	e.advance(time.Minute)
	e.run()
	settleAll(t, e)
	m := metadataService(t, e, 60)
	metadataSteps(t, m, 5)
	e.advance(61 * time.Second)
	metadataSteps(t, m, 12)
	if err := e.st.View(func(tx *store.Tx) error {
		var count int
		if err := tx.ForEach("deletion_receipts", "", "", func(_ string, raw []byte) error {
			var r contract.DeletionReceipt
			if err := json.Unmarshal(raw, &r); err != nil {
				return err
			}
			if r.Outcome == contract.IntentCancelled {
				count++
			}
			return nil
		}); err != nil {
			return err
		}
		if count == 0 {
			return errors.New("prior cancelled history disappeared")
		}
		return retention.CheckMetadata(tx)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleCohortAllThreeHorizonsDrainWithoutResidue(t *testing.T) {
	e, ids, m := lifecycleFixture(t, 12)
	cfg := m.Config()
	cfg.Tombstones.LookupSeconds = 60
	cfg.Outcomes.ReceiptRetainSeconds = 180
	active := terminalService(t, e, cfg)
	e.advance(61 * time.Second)
	metadataSteps(t, active, 20)
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			r, err := tx.MetadataRecord(id)
			if err != nil {
				return err
			}
			if r.Found {
				return errors.New("unprotected tombstone remains")
			}
		}
		for _, bucket := range []string{"record_lifecycle_cohorts", "retention_lifecycle_cohort_index", "retention_lifecycle_cohort_due"} {
			n := 0
			if err := tx.ForEach(bucket, "", "", func(string, []byte) error { n++; return nil }); err != nil {
				return err
			}
			if n != 0 {
				var keys []string
				tx.ForEach(bucket, "", "", func(k string, _ []byte) error { keys = append(keys, k); return nil })
				return fmt.Errorf("%s has residual rows: %q", bucket, keys)
			}
		}
		return retention.CheckMetadata(tx)
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(121 * time.Second)
	metadataSteps(t, active, 20)
	if err := e.st.View(func(tx *store.Tx) error {
		for _, bucket := range []string{"deletion_receipts", "deletion_receipt_ranges", "deletion_receipt_expiry", "metadata_tombstone_due"} {
			n := 0
			if err := tx.ForEach(bucket, "", "", func(string, []byte) error { n++; return nil }); err != nil {
				return err
			}
			if n != 0 {
				var keys []string
				tx.ForEach(bucket, "", "", func(k string, _ []byte) error { keys = append(keys, k); return nil })
				return fmt.Errorf("%s has residual rows: %q", bucket, keys)
			}
		}
		resources := 0
		if err := tx.ForEach("deletion_intent_of", "", "", func(key string, _ []byte) error {
			if strings.HasPrefix(key, "raw\x00") || strings.HasPrefix(key, "derived\x00") {
				return errors.New("record outcome alias survived all horizons")
			}
			resources++
			return nil
		}); err != nil {
			return err
		}
		t.Logf("record lifecycle empty; %d archive-resource aliases remain under their separate history contract", resources)
		return retention.CheckMetadata(tx)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleCohortQueueRotatesPastProtectedGroups(t *testing.T) {
	e, first, m := lifecycleFixture(t, 3)
	if err := e.st.Update(func(tx *store.Tx) error {
		return tx.ProtectEvidence("assessment", "older-protected-cohort", e.binding.Target, first)
	}); err != nil {
		t.Fatal(err)
	}
	next := e.commitInline("/later-cohort", []byte("captured"))
	e.archiveAll()
	e.advance(2 * time.Hour)
	e.run()
	settleAll(t, e)
	cfg := m.Config()
	cfg.Tombstones.LookupSeconds = 60
	active := terminalService(t, e, cfg)
	e.advance(61 * time.Second)
	metadataSteps(t, active, 30)
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range first {
			r, err := tx.MetadataRecord(id)
			if err != nil || !r.Found {
				return errors.New("protected group disappeared")
			}
		}
		r, err := tx.MetadataRecord(next)
		if err != nil {
			return err
		}
		if r.Found {
			return errors.New("protected group starved later work")
		}
		return retention.CheckMetadata(tx)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleCohortFragmentedMembershipKeepsEveryProtectedHole(t *testing.T) {
	e, ids, m := lifecycleFixture(t, 128)
	var held []string
	for i, id := range ids {
		if i%2 == 0 {
			held = append(held, id)
		}
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		return tx.ProtectEvidence("assessment", "fragmented-cohort", e.binding.Target, held)
	}); err != nil {
		t.Fatal(err)
	}
	cfg := m.Config()
	cfg.Tombstones.LookupSeconds = 60
	active := terminalService(t, e, cfg)
	e.advance(61 * time.Second)
	metadataSteps(t, active, 20)
	if err := e.st.View(func(tx *store.Tx) error {
		for i, id := range ids {
			r, err := tx.MetadataRecord(id)
			if err != nil {
				return err
			}
			if r.Found != (i%2 == 0) {
				return fmt.Errorf("protected hole changed at %d", i)
			}
		}
		if err := tx.ForEach("deletion_receipts", "", "", func(_ string, raw []byte) error {
			var receipt contract.DeletionReceipt
			if err := json.Unmarshal(raw, &receipt); err != nil {
				return err
			}
			for _, run := range receipt.Runs {
				if run.From != run.To || run.From%2 != 0 {
					return errors.New("receipt filled a protected hole")
				}
			}
			return nil
		}); err != nil {
			return err
		}
		return retention.CheckMetadata(tx)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleCohortPublicHistoryAndReplayFence(t *testing.T) {
	e, ids, m := lifecycleFixture(t, 4)
	cfg := m.Config()
	cfg.Tombstones.LookupSeconds = 60
	cfg.Outcomes.ReceiptRetainSeconds = 180
	active := terminalService(t, e, cfg)
	before, err := e.ret.Policy(e.custody, e.binding.Target)
	if err != nil {
		t.Fatal(err)
	}
	e.advance(61 * time.Second)
	metadataSteps(t, active, 20)
	q := contract.MetadataHistoryQuery{Target: e.binding.Target, Producer: e.binding.Producer, Epoch: e.epoch, Sequence: 1}
	history, err := active.History(e.custody, q)
	if err != nil || history.State != "committed" || history.EvidenceID != ids[0] || len(history.Receipts) != 2 {
		t.Fatal("cohort public history changed", history, err)
	}
	after, err := e.ret.Policy(e.custody, e.binding.Target)
	if err != nil || after.Status.Done != before.Status.Done {
		t.Fatal("cohort compaction changed completed totals", before.Status, after.Status, err)
	}
	for _, body := range [][]byte{[]byte("full captured bytes"), []byte("different")} {
		_, err := e.st.CommitRecord(e.binding, record(e.binding, e.epoch, 1, e.now(), "/replay-cohort", body), e.ing.Project)
		var api *contract.APIError
		if !errors.As(err, &api) || api.Code != contract.ErrReplayBelowFloor {
			t.Fatal("retired cohort replay was accepted", err)
		}
	}
	e.advance(121 * time.Second)
	metadataSteps(t, active, 20)
	history, err = active.History(e.custody, q)
	if err != nil || history.State != "retired_history" || history.EvidenceID != "" || len(history.Receipts) != 0 {
		t.Fatal("expired cohort history was misrepresented", history, err)
	}
}

func TestLifecycleCohortPassHasAFixedTimeBoundary(t *testing.T) {
	e, ids, m := lifecycleFixture(t, 2)
	if err := e.st.Update(func(tx *store.Tx) error {
		return tx.ProtectEvidence("assessment", "pass-boundary", e.binding.Target, ids)
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(61 * time.Second)
	// Visit the due protected group, then add a later group outside that pass's
	// captured cutoff. The next step must finish the pass rather than chase it.
	visited := false
	for n := 0; n < 4; n++ {
		if _, err := m.Step(); err != nil {
			t.Fatal(err)
		}
		var scan struct {
			After string
			Cut   time.Time
		}
		e.st.View(func(tx *store.Tx) error { _, err := tx.Get("metadata_lifecycle", "lifecycle_scan", &scan); return err })
		if scan.After != "" {
			visited = true
			break
		}
	}
	if !visited {
		t.Fatal("fixture never entered a bounded pass")
	}
	next := e.commitInline("/new-future-cohort", []byte("body"))
	e.archiveAll()
	e.advance(2 * time.Hour)
	e.run()
	settleAll(t, e)
	if _, err := m.Step(); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		var scan struct {
			After string
			Cut   time.Time
		}
		if _, err := tx.Get("metadata_lifecycle", "lifecycle_scan", &scan); err != nil {
			return err
		}
		if scan.After != "" {
			return errors.New("cohort pass followed arrivals beyond its captured cutoff")
		}
		r, err := tx.MetadataRecord(next)
		if err != nil {
			return err
		}
		if !r.Found {
			return errors.New("future group vanished before its pass")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleCohortCleanupBatchesCurrentAliases(t *testing.T) {
	e, ids, m := lifecycleFixture(t, 128)
	cfg := m.Config()
	cfg.Tombstones.LookupSeconds = 60
	active := terminalService(t, e, cfg)
	e.advance(61 * time.Second)
	before := e.st.BackendReads()
	stats, err := active.Step()
	if err != nil {
		t.Fatal(err)
	}
	reads := e.st.BackendReads() - before
	if stats.CompactedOutcomes != 256 || stats.Tombstones != 128 {
		t.Fatalf("incomplete lifecycle %+v", stats)
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if raw, err := e.ret.GetIntent(retention.KindRaw, id); err != nil || raw != nil {
			t.Fatal("individual phase survived", err)
		}
	}
	t.Logf("complete 128-member lifecycle: %d backend reads", reads)
	if e.dsn != "" && reads > 100 {
		t.Fatalf("cohort cleanup still issues per-member reads: %d", reads)
	}
}
