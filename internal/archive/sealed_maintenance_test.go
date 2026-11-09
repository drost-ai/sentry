package archive_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func TestNativeControlWorkerReportsOverdueWithoutProviderProgress(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	e.advance(e.ar.Config().OverdueAfter + time.Second)
	// No archiver Step/build/upload is run. Control must close membership,
	// publish its certificate and report the frozen-bound overdue history.
	if runIndexedSweep(t, e) == 0 {
		t.Fatal("missing independent control item")
	}
	e.advance(31 * time.Second)
	if runIndexedSweep(t, e) == 0 {
		t.Fatal("control item did not persist its next pass")
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return err
			}
			if c == nil || c.State != contract.ArchiveOverdue || c.SegmentID != "" || len(c.History) != 2 {
				t.Fatal("provider-independent overdue missing", c)
			}
		}
		return tx.ForEach("custody", "", "", func(string, []byte) error { t.Fatal("ordinary native rows created by control"); return nil })
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNativeControlBadSealDoesNotBlockHealthyIndependentOverdue(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 66) // 65 log records and one socket group
	bad, healthy := ids[0], ids[len(ids)-1]
	if err := e.st.Update(func(tx *store.Tx) error {
		raw := tx.GetRaw("records", bad)
		var record map[string]any
		if err := json.Unmarshal(raw, &record); err != nil {
			return err
		}
		record["kind"] = "tampered"
		return tx.Put("records", bad, record)
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(e.ar.Config().OverdueAfter + time.Second)
	var handler work.Handler
	for _, r := range e.ar.Runners() {
		if r.Queue == archive.QueueIndexedCustody {
			handler = r.Handle
		}
	}
	if handler == nil {
		t.Fatal("no independent native control worker")
	}
	lease, err := work.Acquire(e.st, archive.IndexedCustodyLease, "bad-seal-control", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	call := func() {
		t.Helper()
		it := e.item(archive.QueueIndexedCustody, "pending")
		if it == nil {
			t.Fatal("no control work")
		}
		_ = handler(ctx, lease, *it)
	}
	call()
	e.advance(31 * time.Second)
	call()
	if err := e.st.View(func(tx *store.Tx) error {
		c, err := archive.GetCustody(tx, healthy)
		if err != nil {
			return err
		}
		if c.State != contract.ArchiveOverdue || len(c.History) != 2 {
			t.Fatal("bad independent group blocked healthy overdue", c)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
