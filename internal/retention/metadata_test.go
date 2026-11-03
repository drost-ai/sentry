package retention_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/assessments"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

func metadataService(t *testing.T, e *env, lookup int64) *retention.Metadata {
	t.Helper()
	cfg := retention.MetadataConfig{}
	cfg.Outcomes.LookupSeconds = lookup
	m, err := retention.NewMetadata(e.st, cfg, []retention.ReferenceIndexer{{Name: "actions", Bucket: "actions", Index: action.IndexMetadataReferences}, {Name: "assessments", Bucket: assessments.Bucket, Index: assessments.IndexMetadataReferences}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
func metadataSteps(t *testing.T, m *retention.Metadata, n int) retention.MetadataStats {
	t.Helper()
	var stats retention.MetadataStats
	for i := 0; i < n; i++ {
		var err error
		stats, err = m.Step()
		if err != nil {
			t.Fatal(err)
		}
	}
	return stats
}
func receipts(t *testing.T, e *env) []contract.DeletionReceipt {
	t.Helper()
	var out []contract.DeletionReceipt
	if err := e.st.View(func(tx *store.Tx) error {
		return tx.ForEach("deletion_receipts", "", "", func(_ string, raw []byte) error {
			var r contract.DeletionReceipt
			if err := json.Unmarshal(raw, &r); err != nil {
				return err
			}
			out = append(out, r)
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	return out
}
func settleAll(t *testing.T, e *env) {
	t.Helper()
	_, err := e.st.Settle(e.binding, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: e.epoch, SettledThrough: e.seq, IdempotencyKey: "metadata-" + contract.NewEpoch(), RestoreIncarnation: e.st.Incarnation()})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCompletedOutcomesKeepExactMembershipAndProtections(t *testing.T) {
	e := newEnv(t)
	ids := []string{}
	for i := 0; i < 8; i++ {
		ids = append(ids, e.commitInline(fmt.Sprintf("/metadata/%d", i), []byte("body")))
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		return tx.ProtectEvidence("assessment", contract.NewID("as"), "demo-web", []string{ids[3]})
	}); err != nil {
		t.Fatal(err)
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	m := metadataService(t, e, 60)
	metadataSteps(t, m, 5)
	if len(receipts(t, e)) != 0 {
		t.Fatal("compacted inside lookup horizon")
	}
	e.advance(time.Minute)
	if st := metadataSteps(t, m, 5); st.CompactedOutcomes != 0 || st.Unsettled == 0 {
		t.Fatalf("compacted an unfenced source: %+v", st)
	}
	settleAll(t, e)
	st := metadataSteps(t, m, 8)
	if st.CompactedOutcomes != 14 || st.Protected == 0 {
		t.Fatalf("compaction %+v", st)
	}
	found := map[string]map[uint64]bool{}
	for _, r := range receipts(t, e) {
		if err := contract.ValidateDocument(r); len(err) > 0 {
			t.Fatalf("receipt contract: %v", err)
		}
		if r.PolicyRevision != 1 || r.Target != "demo-web" || r.Producer != e.binding.Producer || r.Epoch != e.epoch || r.Outcome != contract.IntentDone {
			t.Fatalf("receipt scope %+v", r)
		}
		if found[r.Phase] == nil {
			found[r.Phase] = map[uint64]bool{}
		}
		for _, run := range r.Runs {
			for seq := run.From; seq <= run.To; seq++ {
				if seq == 4 || found[r.Phase][seq] {
					t.Fatalf("receipt contains a hole or duplicate: %d", seq)
				}
				found[r.Phase][seq] = true
			}
		}
	}
	for _, phase := range []string{retention.KindRaw, retention.KindDerived} {
		if len(found[phase]) != 7 {
			t.Fatalf("%s membership %v", phase, found[phase])
		}
		if in, err := e.ret.GetIntent(phase, ids[3]); err != nil || in == nil {
			t.Fatal("protected individual outcome was removed")
		}
		if in, err := e.ret.GetIntent(phase, ids[0]); err != nil || in != nil {
			t.Fatal("unprotected individual outcome was not compacted")
		}
	}
	// Outcome compaction itself does not delete the evidence tombstone.
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			r, err := tx.MetadataRecord(id)
			if err != nil || !r.Found || r.DerivedExpiredAt == nil {
				return errors.New("tombstone disappeared")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestMetadataCompactionRollsBackBeforeReportingProgress(t *testing.T) {
	e := newEnv(t)
	e.commitInline("/atomic-metadata", []byte("body"))
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	settleAll(t, e)
	m := metadataService(t, e, 60)
	metadataSteps(t, m, 4)
	e.advance(time.Minute)
	before, _ := m.Stats()
	boom := errors.New("metadata commit fault")
	m.BeforeCommit = func() error { return boom }
	got, err := m.Step()
	if !errors.Is(err, boom) || got.CompactedOutcomes != 0 {
		t.Fatalf("failed step reported committed progress: %+v %v", got, err)
	}
	after, _ := m.Stats()
	if before != after || len(receipts(t, e)) != 0 {
		t.Fatal("failed compaction mutated stored state")
	}
	m.BeforeCommit = nil
	if got := metadataSteps(t, m, 3); got.CompactedOutcomes != 2 {
		t.Fatalf("retry did not complete: %+v", got)
	}
}

func TestMetadataTombstonesAndReceiptsExpireWithoutReopeningReplay(t *testing.T) {
	e := newEnv(t)
	id := e.commitInline("/metadata-lifecycle", []byte("body"))
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	settleAll(t, e)
	cfg := retention.MetadataConfig{}
	cfg.Outcomes.LookupSeconds = 60
	cfg.Tombstones.LookupSeconds = 60
	cfg.Outcomes.ReceiptRetainSeconds = 120
	m, err := retention.NewMetadata(e.st, cfg, []retention.ReferenceIndexer{{Name: "actions", Bucket: "actions", Index: action.IndexMetadataReferences}, {Name: "assessments", Bucket: assessments.Bucket, Index: assessments.IndexMetadataReferences}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.advance(61 * time.Second)
	st := metadataSteps(t, m, 8)
	if st.CompactedOutcomes != 2 || st.Tombstones != 1 || st.ReceiptsExpired != 0 {
		t.Fatalf("lifecycle %+v", st)
	}
	q := contract.MetadataHistoryQuery{Target: "demo-web", Producer: e.binding.Producer, Epoch: e.epoch, Sequence: 1}
	history, err := m.History(e.custody, q)
	if err != nil || history.State != "committed" || history.EvidenceID != id || len(history.Receipts) != 2 {
		t.Fatalf("exact history %+v %v", history, err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		r, err := tx.MetadataRecord(id)
		if r.Found {
			t.Fatal("tombstone retained")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, body := range [][]byte{[]byte("body"), []byte("changed")} {
		rec := record(e.binding, e.epoch, 1, e.now(), "/metadata-lifecycle", body)
		_, err := e.st.CommitRecord(e.binding, rec, e.ing.Project)
		var ae *contract.APIError
		if !errors.As(err, &ae) || ae.Code != contract.ErrReplayBelowFloor {
			t.Fatalf("resend recreated history: %v", err)
		}
	}
	e.advance(time.Minute)
	st = metadataSteps(t, m, 5)
	if st.ReceiptsExpired != 2 || len(receipts(t, e)) != 0 {
		t.Fatalf("receipt expiry %+v", st)
	}
	history, err = m.History(e.custody, q)
	if err != nil || history.State != "retired_history" || history.EvidenceID != "" || len(history.Receipts) != 0 {
		t.Fatalf("retired history %+v %v", history, err)
	}
	q.Sequence = 2
	history, err = m.History(e.custody, q)
	if err != nil || history.State != "unsettled" {
		t.Fatalf("future identity %+v %v", history, err)
	}
}

func TestReceiptIsPinnedWhileItsIndividualRecordRemains(t *testing.T) {
	e := newEnv(t)
	e.commitInline("/metadata-pin", []byte("body"))
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	settleAll(t, e)
	cfg := retention.MetadataConfig{}
	cfg.Outcomes.LookupSeconds = 1
	cfg.Outcomes.ReceiptRetainSeconds = 1
	m, err := retention.NewMetadata(e.st, cfg, []retention.ReferenceIndexer{{Name: "actions", Bucket: "actions", Index: action.IndexMetadataReferences}, {Name: "assessments", Bucket: assessments.Bucket, Index: assessments.IndexMetadataReferences}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.advance(time.Minute)
	st := metadataSteps(t, m, 8)
	if st.CompactedOutcomes != 2 || st.ReceiptsExpired != 0 || len(receipts(t, e)) != 2 {
		t.Fatalf("receipt lost before tombstone: %+v", st)
	}
}

func TestMetadataReceiptFragmentationKeepsEveryHole(t *testing.T) {
	e := newEnv(t)
	var ids []string
	for i := 0; i < 130; i++ {
		ids = append(ids, e.commitInline(fmt.Sprintf("/fragment/%d", i), []byte("body")))
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		var held []string
		for i, id := range ids {
			if i%2 == 1 {
				held = append(held, id)
			}
		}
		return tx.ProtectEvidence("action", contract.NewID("ac"), "demo-web", held)
	}); err != nil {
		t.Fatal(err)
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	settleAll(t, e)
	e.advance(time.Minute)
	m := metadataService(t, e, 60)
	metadataSteps(t, m, 30)
	membership := map[string]map[uint64]bool{}
	for _, r := range receipts(t, e) {
		raw, _ := json.Marshal(r)
		if len(r.Runs) > 64 || r.Members > 512 || len(raw) > 16<<10 {
			t.Fatal("receipt exceeded bounds")
		}
		if membership[r.Phase] == nil {
			membership[r.Phase] = map[uint64]bool{}
		}
		for _, run := range r.Runs {
			if run.From != run.To || run.From%2 == 0 || membership[r.Phase][run.From] {
				t.Fatalf("fragment contains a hole/duplicate: %+v", run)
			}
			membership[r.Phase][run.From] = true
		}
	}
	if len(membership[retention.KindRaw]) != 65 || len(membership[retention.KindDerived]) != 65 {
		t.Fatalf("lost fragmented membership: %v", membership)
	}
}

func TestMetadataHistoryPaginationAndRestoreFence(t *testing.T) {
	e := newEnv(t)
	id := e.commitInline("/cancelled-history", []byte("body"))
	e.archiveAll()
	settleAll(t, e)
	// A legacy catalog can retain several cancelled attempts for the same
	// source identity. Each is a separate outcome, even under one policy.
	if err := e.st.Update(func(tx *store.Tx) error {
		for i := 0; i < 40; i++ {
			in := retention.Intent{ID: contract.NewID("dl"), Kind: retention.KindRaw, Target: "demo-web", Subject: id, State: contract.IntentCancelled, Policy: 1, CreatedAt: e.now(), UpdatedAt: e.now()}
			if err := tx.Put("deletion_intents", in.ID, in); err != nil {
				return err
			}
			if err := tx.PutRaw("deletion_intent_of", "raw\x00"+id, []byte(in.ID)); err != nil {
				return err
			}
		}
		return tx.Put("deletion_counts", "demo-web\x00cancelled", 40)
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Minute)
	m := metadataService(t, e, 60)
	metadataSteps(t, m, 10)
	q := contract.MetadataHistoryQuery{Target: "demo-web", Producer: e.binding.Producer, Epoch: e.epoch, Sequence: 1}
	first, err := m.History(e.custody, q)
	if err != nil || len(first.Receipts) != 32 || first.NextCursor == "" {
		t.Fatalf("first page %+v %v", first, err)
	}
	q.Cursor = first.NextCursor
	next, err := m.History(e.custody, q)
	if err != nil || len(next.Receipts) != 8 || next.NextCursor != "" {
		t.Fatalf("last page %+v %v", next, err)
	}
	seen := map[string]bool{}
	for _, r := range append(first.Receipts, next.Receipts...) {
		if seen[r.ReceiptID] {
			t.Fatal("duplicate receipt across pages")
		}
		seen[r.ReceiptID] = true
	}
	changed := q
	changed.Sequence = 2
	if _, err := m.History(e.custody, changed); err == nil {
		t.Fatal("cursor accepted another identity")
	}

	backup := filepath.Join(t.TempDir(), "backup")
	if _, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: e.st, Validate: retention.CheckMetadata}, backup); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "restored")
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	bc, err := boltcat.Open(filepath.Join(dst, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, restored, _, err := migrate.RestoreCopy(ctx, backup, migrate.Destination{Backend: bc, StateDir: dst, Discard: func(context.Context) error { return nil }, Open: func() (*store.Store, error) {
		return store.Open(store.Options{Dir: dst, KeyFile: e.keyFile, Installation: inst, Catalog: bc, Clock: e.now})
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if err := restored.Update(func(tx *store.Tx) error {
		_, err := tx.BeginRestoreGeneration(store.RestorePoint{RestoreID: "rs_metadata_history"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rm, err := retention.NewMetadata(restored, m.Config(), []retention.ReferenceIndexer{{Name: "actions", Bucket: "actions", Index: action.IndexMetadataReferences}, {Name: "assessments", Bucket: assessments.Bucket, Index: assessments.IndexMetadataReferences}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rm.History(e.custody, q)
	var ae *contract.APIError
	if !errors.As(err, &ae) || ae.Code != contract.ErrCursorExpired {
		t.Fatalf("old cursor after restore: %v", err)
	}
	q.Cursor = ""
	after, err := rm.History(e.custody, q)
	if err != nil || len(after.Receipts) != 32 || after.Receipts[0].ReceiptID != first.Receipts[0].ReceiptID {
		t.Fatalf("restored receipts changed: %+v %v", after, err)
	}
}

func TestMetadataValidationRejectsCorruptReceiptsAndBackup(t *testing.T) {
	e := newEnv(t)
	e.commitInline("/receipt-corrupt", []byte("body"))
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	settleAll(t, e)
	e.advance(time.Minute)
	m := metadataService(t, e, 60)
	metadataSteps(t, m, 8)
	rs := receipts(t, e)
	if len(rs) != 2 {
		t.Fatalf("receipts %d", len(rs))
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
	bad := rs[0]
	bad.Runs[0].To++
	if err := e.st.Update(func(tx *store.Tx) error { return tx.Put("deletion_receipts", bad.ReceiptID, bad) }); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(retention.CheckMetadata); err == nil {
		t.Fatal("corrupt membership accepted")
	}
	dst := filepath.Join(t.TempDir(), "bad-backup")
	if _, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: e.st, Validate: retention.CheckMetadata}, dst); err == nil {
		t.Fatal("corrupt provenance was backed up")
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed backup left a usable directory")
	}
}

func TestRetentionKeepsInputUntilProtectedConsumerPassesIt(t *testing.T) {
	e := newEnv(t)
	id := e.commitInline("/pending-consumer", []byte("input"))
	e.archiveAll()
	e.protected = []string{"detector"}
	e.reopen()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	if err := e.readErr(id); err != nil {
		t.Fatalf("pending processing input expired: %v", err)
	}
	if err := e.st.Update(func(tx *store.Tx) error { head, _ := tx.Head(); return tx.SetCheckpoint("detector", head) }); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Minute)
	e.run()
	if err := e.readErr(id); err == nil {
		t.Fatal("retention did not resume after consumer progress")
	}
}
