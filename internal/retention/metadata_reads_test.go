package retention_test

import (
	"fmt"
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
	metadataSteps(t, m, 6) // finish the bounded index setup before timing cleanup
	e.advance(61 * time.Second)
	before := e.st.BackendReads()
	started := time.Now()
	var st retention.MetadataStats
	for i := 0; i < 32; i++ {
		st, err = m.Step()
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
	if e.dsn != "" && reads > 400 {
		t.Fatalf("point reads still dominate a bounded cleanup batch: %d", reads)
	}
}
