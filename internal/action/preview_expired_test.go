package action_test

import (
	"encoding/json"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// A baseline sample whose raw record has expired while its derived data is
// still inside the baseline window cannot show whether the predicate matches
// it. A preview must still answer, and must count the sample as matched and
// indeterminate (a wider estimate, never a narrower one), exactly as it does
// for a record whose bytes were evicted to the archive. It used to fail the
// whole preview with "expired".
func TestPreviewCountsRawExpiredBaselineSamplesAsIndeterminate(t *testing.T) {
	w := newWorld(t, nil, nil)
	expired := w.allIDs[:3]
	if err := w.env.Platform.Store.Update(func(tx *store.Tx) error {
		for _, id := range expired {
			if _, err := tx.ExpireRaw(id, "test: raw period ended"); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r := call(t, w.env, w.tok("defender"), "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: denyPredicate()})
	if r.status != 200 {
		t.Fatalf("preview with raw-expired baseline samples: %d %s", r.status, r.body)
	}
	var p contract.ImpactPreview
	if err := json.Unmarshal(r.body, &p); err != nil {
		t.Fatal(err)
	}
	if p.Baseline.Considered != len(w.allIDs) || p.Baseline.Indeterminate != len(expired) || p.Baseline.Matched < len(expired)+1 {
		t.Fatalf("baseline %+v: want %d considered, %d indeterminate and at least %d matched", p.Baseline, len(w.allIDs), len(expired), len(expired)+1)
	}
}
