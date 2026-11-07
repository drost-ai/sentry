package retention_test

import (
	"fmt"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/assessments"
	"github.com/drost-ai/sentry/internal/retention"
)

// Exercise the complete lifecycle, including receipt membership and replay
// fences, so batching cannot make a cheaper pass by omitting its work.
func TestMetadataCompactionBatchesPointReads(t *testing.T) {
	e := newEnv(t)
	const count = 128
	for i := 0; i < count; i++ {
		e.commitInline(fmt.Sprintf("/batch-history/%d", i), []byte("body"))
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	settleAll(t, e)
	cfg := retention.MetadataConfig{}
	cfg.Outcomes.LookupSeconds = 60
	cfg.Tombstones.LookupSeconds = 60
	m, err := retention.NewMetadata(e.st, cfg, []retention.ReferenceIndexer{{Name: "actions", Bucket: "actions", Index: action.IndexMetadataReferences}, {Name: "assessments", Bucket: assessments.Bucket, Index: assessments.IndexMetadataReferences}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// This is a query-complexity gate at a fixed input and batch size. Under
	// machine load the real scheduler legitimately shrinks its next pass, which
	// adds fixed pass overhead without introducing per-record point reads.
	// Adaptive pacing itself is covered by the queue/backlog scheduling tests.
	for i := 0; i < 6; i++ {
		if _, err := m.StepFixedBatchForCostTest(256); err != nil {
			t.Fatal(err)
		}
	}
	e.advance(61 * time.Second)
	before := e.st.BackendReads()
	started := time.Now()
	var st retention.MetadataStats
	for i := 0; i < 32; i++ {
		st, err = m.StepFixedBatchForCostTest(256)
		if err != nil {
			t.Fatal(err)
		}
		if st.Tombstones == count {
			break
		}
	}
	reads := e.st.BackendReads() - before
	t.Logf("%d outcomes, %d tombstones: %d backend reads, %s, scheduling=%+v", st.CompactedOutcomes, st.Tombstones, reads, time.Since(started), m.Scheduling())
	if st.CompactedOutcomes != 2*count || st.Tombstones != count {
		t.Fatalf("incomplete cleanup: %+v", st)
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
	if e.dsn != "" && reads > 120 {
		t.Fatalf("point reads still dominate a bounded cleanup batch: %d", reads)
	}
}

// Alternating protected sequences force one range per retained member. The
// receipt must keep every hole.
func TestReceiptInsertionKeepsFragmentedMembership(t *testing.T) {
	e := newEnv(t)
	const count = 128
	var protected []string
	for i := 0; i < count; i++ {
		id := e.commitInline(fmt.Sprintf("/fragmented-history/%d", i), []byte("body"))
		if i%2 == 0 {
			protected = append(protected, id)
		}
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		return tx.ProtectEvidence("assessment", contract.NewID("as"), e.binding.Target, protected)
	}); err != nil {
		t.Fatal(err)
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	settleAll(t, e)
	m := metadataService(t, e, 60)
	metadataSteps(t, m, 6)
	e.advance(61 * time.Second)
	before := e.st.BackendReads()
	var stats retention.MetadataStats
	for i := 0; i < 24; i++ {
		stats = metadataSteps(t, m, 1)
		if stats.CompactedOutcomes == count {
			break
		}
	}
	reads := e.st.BackendReads() - before
	if stats.CompactedOutcomes != count || stats.Tombstones != 0 {
		t.Fatalf("omitted history: %+v", stats)
	}
	t.Logf("%d fragmented outcomes, %d backend reads", stats.CompactedOutcomes, reads)
	var rawMembers, derivedMembers uint64
	for _, r := range receipts(t, e) {
		for _, run := range r.Runs {
			if run.From != run.To || run.From%2 != 0 {
				t.Fatalf("receipt crossed a protected hole: %+v", run)
			}
		}
		if r.Phase == retention.KindRaw {
			rawMembers += r.Members
		} else {
			derivedMembers += r.Members
		}
	}
	if rawMembers != count/2 || derivedMembers != count/2 {
		t.Fatalf("membership lost: %d/%d", rawMembers, derivedMembers)
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
}
