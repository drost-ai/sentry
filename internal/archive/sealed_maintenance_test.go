package archive_test

import (
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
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
