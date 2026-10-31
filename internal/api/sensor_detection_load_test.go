package api_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// Found in KS-19 (Q-01): on PostgreSQL the detector fell behind the
// envelope's sensor ingest. It opened a read transaction per journal event
// to load the record (sensor kinds no rule evaluates included) and several
// per HTTP record, each with its round trips: 1.1 transactions and 1.3
// backend reads per sensor record here. A batch now loads in one
// transaction with its rows read together, and kinds no rule evaluates are
// not loaded. (The counts include the test's own lag polling, so the
// bounds are loose: they catch the per-event pattern, not small drifts.)
func TestDetectorLoadsSensorRecordsInBatches(t *testing.T) {
	f := newSensorFixture(t)
	st, det := f.env.Platform.Store, f.env.Platform.Detector
	settle := func() {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for det.Lag() > 0 {
			if time.Now().After(deadline) {
				t.Fatalf("detector lag %d", det.Lag())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	settle()
	views, reads := st.Views(), st.BackendReads()
	const batches, perBatch = 10, 50
	for b := 0; b < batches; b++ {
		var recs []contract.SensorRecord
		for i := 0; i < perBatch; i++ {
			switch {
			case i%7 == 0:
				recs = append(recs, f.exec(fmt.Sprintf("load-%d-%d", b, i), []byte("x")))
			case i%2 == 0:
				recs = append(recs, f.exit(fmt.Sprintf("load-%d-%d", b, i)))
			default:
				recs = append(recs, f.heartbeat(contract.SourceAvailable, true, 0))
			}
		}
		f.commit(recs...)
	}
	settle()
	n := float64(batches * perBatch)
	views, reads = st.Views()-views, st.BackendReads()-reads
	t.Logf("%d sensor records detected: %d read transactions (%.2f per record), %d backend reads (%.2f per record), catalog %s", batches*perBatch, views, float64(views)/n, reads, float64(reads)/n, st.Catalog().Kind)
	if float64(views)/n > 0.5 {
		t.Fatalf("%.2f read transactions per sensor record", float64(views)/n)
	}
	// On PostgreSQL every read is a round trip.
	if st.Catalog().Kind == "postgresql" && float64(reads)/n > 0.8 {
		t.Fatalf("%.2f backend reads per sensor record", float64(reads)/n)
	}
}
