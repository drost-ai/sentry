package retention_test

import (
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

// KS-19 Q-01 proof fixtures: a catalog-only record is expired outright in
// the transaction that selects it, and that transaction checks everything
// dispatch checks. A policy disabled or extended after the pass read it
// is seen there (the record is only planned, and dispatch cancels it);
// a hold or a preservation claim placed before it keeps the record
// (deferred, no intent); a preserved record's raw bytes expire and its
// derived history stays; intents planned earlier (by an older version or
// under a superseded revision) still complete at dispatch, catalog-only,
// after a crash before dispatch.
func TestCatalogOnlyExpiryIsChecked(t *testing.T) {
	for _, mode := range []string{"live", "disable", "extend", "hold", "claim", "preserved", "drain"} {
		t.Run(mode, func(t *testing.T) {
			e := newEnv(t)
			id := e.commitInline("/catalog-only/"+mode, []byte("small body"))
			e.archiveAll()
			e.apply(e.spec(time.Hour, time.Hour))
			e.advance(2 * time.Hour)
			if mode == "preserved" {
				if err := e.st.Update(func(tx *store.Tx) error { return retention.MarkPreserved(tx, id) }); err != nil {
					t.Fatal(err)
				}
			}
			planned, dispatched := false, false
			e.ret.Faults = &retention.Faults{
				BeforePlan: func() error {
					if planned {
						return nil
					}
					planned = true
					switch mode {
					case "disable", "extend", "drain":
						spec := e.spec(100*time.Hour, 100*time.Hour)
						switch mode {
						case "disable":
							spec.Enabled = false
						case "drain":
							spec = e.spec(time.Hour, time.Hour) // a new revision, the same periods
						}
						e.apply(spec)
					case "hold":
						if _, err := e.ret.PlaceHold(e.custody, contract.HoldRequest{Target: "demo-web", EvidenceIDs: []string{id}, Reason: "before planning", IdempotencyKey: "hold-catalog-only"}); err != nil {
							t.Fatal(err)
						}
					case "claim":
						if err := e.st.Update(func(tx *store.Tx) error { _, _, err := retention.Claim(tx, id, "pj_catalogonly"); return err }); err != nil {
							t.Fatal(err)
						}
					}
					return nil
				},
				BeforeDispatch: func() error {
					if mode == "drain" && !dispatched {
						dispatched = true
						return errors.New("crash before dispatch")
					}
					return nil
				},
			}
			e.run()
			if mode == "drain" {
				if in, _ := e.ret.GetIntent(retention.KindRaw, id); in == nil || in.State != contract.IntentPlanned || in.CatalogOnly {
					t.Fatalf("planned under a superseded revision, then a crash: %+v", in)
				}
				e.advance(2 * time.Minute) // the failed item's retry
				e.run()
			}
			raw, _ := e.ret.GetIntent(retention.KindRaw, id)
			derived, _ := e.ret.GetIntent(retention.KindDerived, id)
			readErr := e.readErr(id)
			switch mode {
			case "live", "drain":
				if readErr == nil || raw == nil || raw.State != contract.IntentDone || !raw.CatalogOnly || derived == nil || derived.State != contract.IntentDone || !derived.CatalogOnly {
					t.Fatalf("read %v, raw %+v, derived %+v", readErr, raw, derived)
				}
			case "preserved":
				if readErr == nil || raw == nil || raw.State != contract.IntentDone || derived != nil {
					t.Fatalf("preserved record: read %v, raw %+v, derived %+v", readErr, raw, derived)
				}
				var tomb *store.Tombstone
				e.st.View(func(tx *store.Tx) error { tomb, _ = tx.RecordTombstone(id); return nil })
				if tomb == nil || tomb.DerivedExpiredAt != nil {
					t.Fatalf("a preserved record's derived history expired: %+v", tomb)
				}
			case "disable", "extend":
				if readErr != nil || raw == nil || raw.State != contract.IntentCancelled || derived != nil {
					t.Fatalf("policy %s after the pass read it: read %v, raw %+v, derived %+v", mode, readErr, raw, derived)
				}
			case "hold", "claim":
				if readErr != nil || raw != nil || derived != nil {
					t.Fatalf("%s before planning: read %v, raw %+v, derived %+v", mode, readErr, raw, derived)
				}
			}
		})
	}
}

// KS-19 Q-01: retention transactions stay within a writer-time budget.
// Past it a transaction's batch halves (down to 16 records); every record
// still expires, in more, shorter transactions.
func TestRetentionBatchesShrinkUnderTheWriterBudget(t *testing.T) {
	e := newEnv(t)
	const n = 100
	var ids []string
	for i := 0; i < n; i++ {
		ids = append(ids, e.commitInline("/budget/"+string(rune('a'+i%26))+string(rune('a'+i/26)), []byte("small body")))
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.ret.Budget = time.Nanosecond // every transaction exceeds it
	e.run()
	st := e.ret.Stats()
	if st.Batch != 16 || st.RawExpired != n || st.DerivedExpired != n {
		t.Fatalf("under a tiny budget: %+v", st)
	}
	for _, id := range ids {
		if err := e.readErr(id); err == nil {
			t.Fatalf("%s survived its retention period", id)
		}
	}
}
