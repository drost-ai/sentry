package archive_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// Reading a grouped sensor projection by evidence ID alone once searched
// every live group. The record lookup places it; the read must be scoped.
func TestSensorProjectionReadByIDIsPlacedByItsRecord(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	b := mixedCostRegister(t, e)[0]
	var records []*contract.SensorRecord
	var ids []string
	for seq := 1; seq <= 3; seq++ {
		r := mixedCostSensor(b.Target, 0, seq, e.now())
		r.Workload.PodUID = fmt.Sprintf("%08d-4708-415c-bb8f-fd7322eb5a14", seq+100)
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		records = append(records, r)
		ids = append(ids, r.Identity.EvidenceID())
	}
	results, err := e.st.CommitSensorRecords(b, records, []store.SensorHook{e.ar.ExtendSensor})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
	}
	wasEnabled := writerdiag.Enabled()
	writerdiag.Enable(true)
	defer writerdiag.Enable(wasEnabled)
	stop, err := writerdiag.StartBucketAudit([]string{"sensor_observations"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		// A fresh transaction each time: no earlier read has placed the record.
		if err := e.st.Update(func(tx *store.Tx) error {
			obs, found, err := tx.SensorObservation(id)
			if err != nil || !found || obs.EvidenceID != id {
				t.Fatal("projection", id, found, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.st.View(func(tx *store.Tx) error {
		if _, found, err := tx.SensorObservation("ev1_00000000000000000000000000000000"); err != nil || found {
			t.Fatal("an unknown ID must stay absent", found, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	stop()
	scoped := uint64(0)
	for _, r := range writerdiag.TakeBucketAudit().Reads {
		if r.Operation == "native_global" && r.Calls > 1 {
			// One search remains for the unknown ID, which no record places.
			t.Errorf("%s: %d all-group searches for %d keys", r.Bucket, r.Calls, r.Keys)
		}
		if r.Operation == "native_overlay" {
			scoped += r.Calls
		}
	}
	if e.st.Catalog().Kind == "postgresql" && scoped < 3 {
		t.Fatal("the audit observed no scoped projection reads; the measurement is vacuous", scoped)
	}
}
