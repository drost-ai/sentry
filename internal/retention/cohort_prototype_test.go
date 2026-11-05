package retention_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/lifecyclecohort"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

// Real existing retention produces the prototype's input. The codec must
// preserve its exact original rows and IDs, without claiming that encoding
// itself authorizes removal of any catalog row or a protected exception.
func TestLifecycleCohortPreservesRealCompletedFactsAndProtectedHoles(t *testing.T) {
	e := newEnv(t)
	const count = 128
	ids := make([]string, count)
	protected := map[string]bool{}
	for i := range ids {
		ids[i] = e.commitInline(fmt.Sprintf("/cohort/%d", i), bytes.Repeat([]byte{byte(i)}, 4096))
	}
	e.archiveAll()
	for i, id := range ids {
		if i%7 != 0 {
			continue
		}
		_, err := e.ret.PlaceHold(e.custody, contract.HoldRequest{Target: e.binding.Target, EvidenceIDs: []string{id}, Reason: "cohort exception", IdempotencyKey: fmt.Sprintf("cohort-hold-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		protected[id] = true
	}
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	var source lifecyclecohort.Source
	var members []lifecyclecohort.Member
	originals := map[string][]byte{}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			rec, err := tx.MetadataRecord(id)
			if err != nil {
				return err
			}
			originals[id] = bytes.Clone(tx.GetRaw("records", id))
			if protected[id] {
				if rec.RawExpiredAt != nil || rec.DerivedExpiredAt != nil {
					return fmt.Errorf("protected record expired")
				}
				continue
			}
			if !rec.Found || rec.RawExpiredAt == nil || rec.DerivedExpiredAt == nil {
				return fmt.Errorf("record was not fully expired")
			}
			s := lifecyclecohort.Source{Installation: rec.Identity.Installation, Target: rec.Identity.Target, Producer: rec.Identity.Producer, Epoch: rec.Identity.Epoch}
			if len(members) == 0 {
				source = s
			} else if source != s {
				return fmt.Errorf("fixture crossed a source epoch")
			}
			raw := bytes.Clone(tx.GetRaw("deletion_intents", string(tx.GetRaw("deletion_intent_of", retention.KindRaw+"\x00"+id))))
			derived := bytes.Clone(tx.GetRaw("deletion_intents", string(tx.GetRaw("deletion_intent_of", retention.KindDerived+"\x00"+id))))
			var r, d retention.Intent
			if json.Unmarshal(raw, &r) != nil || json.Unmarshal(derived, &d) != nil || r.State != contract.IntentDone || d.State != contract.IntentDone || !r.CatalogOnly || !d.CatalogOnly || r.Subject != id || d.Subject != id {
				return fmt.Errorf("fixture outcomes are not matching completed catalog work")
			}
			members = append(members, lifecyclecohort.Member{Sequence: rec.Identity.Sequence, Record: originals[id], RawID: r.ID, RawOutcome: raw, DerivedID: d.ID, DerivedOutcome: derived})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(members) != count-len(protected) {
		t.Fatal("incorrect sparse membership")
	}
	cohortID, encoded, refs, err := lifecyclecohort.Encode(source, members)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := lifecyclecohort.Decode(cohortID, encoded)
	if err != nil {
		t.Fatal(err)
	}
	wanted := map[uint64]lifecyclecohort.Member{}
	originalBytes := 0
	for _, m := range members {
		wanted[m.Sequence] = m
		originalBytes += len(m.Record) + len(m.RawOutcome) + len(m.DerivedOutcome)
	}
	for _, ref := range refs {
		if protected[ref.Identity.EvidenceID()] {
			t.Fatal("cohort filled a protected hole")
		}
		got, err := decoded.Resolve(ref)
		want := wanted[ref.Identity.Sequence]
		if err != nil || got.RawID != want.RawID || got.DerivedID != want.DerivedID || !bytes.Equal(got.Record, want.Record) || !bytes.Equal(got.RawOutcome, want.RawOutcome) || !bytes.Equal(got.DerivedOutcome, want.DerivedOutcome) {
			t.Fatal("completed facts changed")
		}
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for id, want := range originals {
			if !bytes.Equal(tx.GetRaw("records", id), want) {
				return fmt.Errorf("prototype mutated a source record")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d exact members, %d protected holes; original fact bytes %d, cohort bytes %d (locator/storage integration not measured)", len(members), len(protected), originalBytes, len(encoded))
}
