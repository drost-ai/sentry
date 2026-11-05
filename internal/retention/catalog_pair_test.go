package retention_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

func legacyCatalogOutcomes(t *testing.T, e *env, ids []string) {
	t.Helper()
	// Reconstruct the actual schema-8 representation with the same facts and
	// IDs. Counters/references already count both outcomes and do not change.
	for _, id := range ids {
		raw, err := e.ret.GetIntent(retention.KindRaw, id)
		if err != nil || raw == nil {
			t.Fatalf("raw fixture %v %v", raw, err)
		}
		derived, err := e.ret.GetIntent(retention.KindDerived, id)
		if err != nil || derived == nil {
			t.Fatalf("derived fixture %v %v", derived, err)
		}
		if err := e.st.Update(func(tx *store.Tx) error {
			if err := tx.Delete("deletion_catalog_pairs", id); err != nil {
				return err
			}
			due := store.TimeKey(raw.UpdatedAt) + "\x00" + id
			if derived.UpdatedAt.Before(raw.UpdatedAt) {
				due = store.TimeKey(derived.UpdatedAt) + "\x00" + id
			}
			if err := tx.Delete("deletion_catalog_pair_due", due); err != nil {
				return err
			}
			for _, in := range []*retention.Intent{raw, derived} {
				key := "\x01finished\x00" + store.TimeKey(in.UpdatedAt) + "\x00" + in.ID
				if err := tx.Put("deletion_intents", key, in); err != nil {
					return err
				}
				if err := tx.PutRaw("deletion_intent_of", in.Kind+"\x00"+id, []byte(key)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCatalogPairPreservesBothOutcomesWithFewerStoredKeys(t *testing.T) {
	e, ids := terminalFixture(t, 8, false)
	before := map[string]*retention.Intent{}
	var pairedBytes, legacyBytes int
	for _, id := range ids {
		for _, phase := range []string{retention.KindRaw, retention.KindDerived} {
			in, err := e.ret.GetIntent(phase, id)
			if err != nil || in == nil || !in.CatalogOnly || in.State != contract.IntentDone {
				t.Fatalf("outcome %+v %v", in, err)
			}
			before[id+phase] = in
			b, _ := json.Marshal(in)
			legacyBytes += len(b)
		}
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			value := tx.GetRaw("deletion_catalog_pairs", id)
			if value == nil {
				return errors.New("catalog pair was not stored")
			}
			pairedBytes += len(value)
			for _, phase := range []string{retention.KindRaw, retention.KindDerived} {
				if tx.GetRaw("deletion_intent_of", phase+"\x00"+id) != nil {
					return errors.New("redundant individual outcome alias")
				}
			}
		}
		return retention.CheckMetadata(tx)
	}); err != nil {
		t.Fatal(err)
	}
	if pairedBytes >= legacyBytes {
		t.Fatalf("pair payload did not shrink: pair=%d legacy=%d", pairedBytes, legacyBytes)
	}
	t.Logf("8 records: %d paired payload bytes instead of %d individual payload bytes; two stored keys instead of four per record", pairedBytes, legacyBytes)
	e.reopen()
	for key, want := range before {
		got, err := e.ret.GetIntent(want.Kind, want.Subject)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("restart altered %s: %+v %+v %v", key, got, want, err)
		}
	}
	m := terminalService(t, e, terminalConfig())
	metadataSteps(t, m, 6)
	e.advance(61 * time.Second)
	if st := metadataSteps(t, m, 8); st.CompactedOutcomes != 0 || st.Unsettled == 0 {
		t.Fatalf("unsettled pair compacted: %+v", st)
	}
	settleAll(t, e)
	st := metadataSteps(t, m, 8)
	if st.CompactedOutcomes != 16 || st.DirectRetired != 0 || len(receipts(t, e)) != 2 {
		t.Fatalf("promised receipt history %+v", st)
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
}

func TestCatalogPairsAndLegacyOutcomesShareOneFairBudget(t *testing.T) {
	e, ids := terminalFixture(t, 300, true)
	legacyCatalogOutcomes(t, e, ids[:150])
	m := terminalService(t, e, terminalConfig())
	metadataSteps(t, m, 8)
	e.advance(181 * time.Second)
	var prior retention.MetadataStats
	for i := 0; i < 128; i++ {
		st, err := m.Step()
		if err != nil {
			t.Fatal(err)
		}
		if st.CompactedOutcomes-prior.CompactedOutcomes > uint64(m.Scheduling().PreviousBatch) {
			t.Fatalf("two queues exceeded one budget: previous=%+v current=%+v schedule=%+v", prior, st, m.Scheduling())
		}
		prior = st
		if st.DirectRetired == 300 {
			break
		}
	}
	if prior.DirectRetired != 300 || prior.CompactedOutcomes != 600 {
		t.Fatalf("mixed representations did not drain: %+v", prior)
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if terminalPresent(t, e, id) {
			t.Fatal("mixed terminal row survived")
		}
	}
}

func TestCatalogPairCorruptionRefusesWholeStep(t *testing.T) {
	for _, mode := range []string{"version", "subject", "target", "duplicate_ids", "missing_phase", "time", "reference_count", "missing_index", "wrong_index", "duplicate_alias"} {
		t.Run(mode, func(t *testing.T) {
			e, ids := terminalFixture(t, 2, true)
			m := terminalService(t, e, terminalConfig())
			metadataSteps(t, m, 6)
			e.advance(181 * time.Second)
			var original []byte
			id := ids[1]
			var key string
			raw, _ := e.ret.GetIntent(retention.KindRaw, id)
			key = store.TimeKey(raw.UpdatedAt) + "\x00" + id
			if err := e.st.Update(func(tx *store.Tx) error {
				original = append([]byte(nil), tx.GetRaw("deletion_catalog_pairs", id)...)
				var p map[string]any
				if err := json.Unmarshal(original, &p); err != nil {
					return err
				}
				switch mode {
				case "version":
					p["version"] = 99
				case "subject":
					p["subject"] = ids[0]
				case "target":
					p["target"] = "another-target"
				case "duplicate_ids":
					p["derived"].(map[string]any)["id"] = p["raw"].(map[string]any)["id"]
				case "missing_phase":
					delete(p, "raw")
				case "time":
					p["raw"].(map[string]any)["updated_at"] = "2000-01-01T00:00:00Z"
				case "reference_count":
					return tx.Put("metadata_outcome_references", id, 1)
				case "missing_index":
					return tx.Delete("deletion_catalog_pair_due", key)
				case "wrong_index":
					return tx.PutRaw("deletion_catalog_pair_due", key, []byte(ids[0]))
				case "duplicate_alias":
					return tx.PutRaw("deletion_intent_of", retention.KindRaw+"\x00"+id, []byte("other"))
				}
				return tx.Put("deletion_catalog_pairs", id, p)
			}); err != nil {
				t.Fatal(err)
			}
			if err := e.st.View(retention.CheckMetadata); err == nil {
				t.Fatal("validator accepted corrupt pair")
			}
			// A missing queue entry cannot be discovered by a bounded queue pass;
			// the explicit validator/backup gate must catch it. Other corrupt due
			// rows abort the entire maintenance transaction, including earlier rows.
			if mode != "missing_index" {
				before, _ := m.Stats()
				if _, err := m.Step(); err == nil {
					t.Fatal("maintenance accepted corrupt pair")
				}
				after, _ := m.Stats()
				if !reflect.DeepEqual(before, after) || !terminalPresent(t, e, ids[0]) {
					t.Fatal("failed pair maintenance committed earlier work")
				}
			}
		})
	}
}

func TestCatalogPairCanCompactOnePhaseWithoutLosingItsSibling(t *testing.T) {
	e, ids := terminalFixture(t, 1, true)
	id := ids[0]
	raw, _ := e.ret.GetIntent(retention.KindRaw, id)
	derived, _ := e.ret.GetIntent(retention.KindDerived, id)
	later := derived.UpdatedAt.Add(120 * time.Second)
	if err := e.st.Update(func(tx *store.Tx) error {
		var p map[string]any
		if _, err := tx.Get("deletion_catalog_pairs", id, &p); err != nil {
			return err
		}
		p["derived"].(map[string]any)["updated_at"] = later
		return tx.Put("deletion_catalog_pairs", id, p)
	}); err != nil {
		t.Fatal(err)
	}
	m := terminalService(t, e, terminalConfig())
	metadataSteps(t, m, 6)
	e.advance(61 * time.Second)
	st := metadataSteps(t, m, 8)
	if st.CompactedOutcomes != 1 || st.Tombstones != 0 || st.Receipts != 1 {
		t.Fatalf("partial compaction %+v", st)
	}
	if in, err := e.ret.GetIntent(retention.KindRaw, id); err != nil || in != nil {
		t.Fatalf("compacted raw phase %+v %v", in, err)
	}
	if in, err := e.ret.GetIntent(retention.KindDerived, id); err != nil || in == nil || in.ID != derived.ID || !in.UpdatedAt.Equal(later) {
		t.Fatalf("sibling changed %+v %v", in, err)
	}
	rs := receipts(t, e)
	if len(rs) != 1 || rs[0].Phase != retention.KindRaw || !rs[0].FirstOutcomeAt.Equal(raw.UpdatedAt) {
		t.Fatalf("wrong exact receipt %+v", rs)
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
	e.reopen()
	m = terminalService(t, e, terminalConfig())
	e.advance(120 * time.Second)
	st = metadataSteps(t, m, 12)
	if st.CompactedOutcomes != 2 || st.Tombstones != 1 {
		t.Fatalf("partial pair did not finish after restart %+v", st)
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
}

func TestCatalogPairUpgradeKeepsIndividualHistory(t *testing.T) {
	e, ids := terminalFixture(t, 4, true)
	legacyCatalogOutcomes(t, e, ids)
	before := map[string]*retention.Intent{}
	for _, id := range ids {
		for _, phase := range []string{retention.KindRaw, retention.KindDerived} {
			in, err := e.ret.GetIntent(phase, id)
			if err != nil {
				t.Fatal(err)
			}
			before[id+phase] = in
		}
	}
	if err := e.st.Update(func(tx *store.Tx) error { return tx.PutRaw("meta", "schema_version", []byte("8")) }); err != nil {
		t.Fatal(err)
	}
	e.reopen()
	for key, want := range before {
		got, err := e.ret.GetIntent(want.Kind, want.Subject)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("upgrade rewrote %s: %+v %+v %v", key, got, want, err)
		}
	}
	if err := e.st.View(func(tx *store.Tx) error {
		if string(tx.GetRaw("meta", "schema_version")) != fmt.Sprint(store.SchemaVersion) {
			t.Fatal("old writer not fenced")
		}
		return retention.CheckMetadata(tx)
	}); err != nil {
		t.Fatal(err)
	}
	// Fresh completions after the upgrade use the pair representation alongside
	// the untouched individual outcomes; both drain under one lookup policy.
	id := e.commitInline("/after-schema-upgrade", []byte("body"))
	e.archiveAll()
	e.advance(2 * time.Hour)
	e.run()
	settleAll(t, e)
	if err := e.st.View(func(tx *store.Tx) error {
		if tx.GetRaw("deletion_catalog_pairs", id) == nil {
			t.Fatal("new completion did not use compact representation")
		}
		return retention.CheckMetadata(tx)
	}); err != nil {
		t.Fatal(err)
	}
	m := terminalService(t, e, terminalConfig())
	metadataSteps(t, m, 8)
	e.advance(181 * time.Second)
	if st := metadataSteps(t, m, 16); st.CompactedOutcomes != 10 || st.Tombstones != 5 {
		t.Fatalf("mixed upgrade lifecycle %+v", st)
	}
}

func TestDefaultWriterKeepsIndividualOutcomesAndReadsExistingPairs(t *testing.T) {
	e, ids := terminalFixture(t, 1, true)
	e.paired = false
	e.reopen()
	if mode := e.ret.CatalogOutcomeEncoding(); mode != "individual" {
		t.Fatalf("unqualified representation is the default: %s", mode)
	}
	for _, phase := range []string{retention.KindRaw, retention.KindDerived} {
		if in, err := e.ret.GetIntent(phase, ids[0]); err != nil || in == nil {
			t.Fatalf("existing pair unreadable: %+v %v", in, err)
		}
	}
	id := e.commitInline("/default-writer", []byte("body"))
	e.archiveAll()
	e.advance(2 * time.Hour)
	e.run()
	settleAll(t, e)
	if err := e.st.View(func(tx *store.Tx) error {
		if tx.GetRaw("deletion_catalog_pairs", id) != nil {
			t.Fatal("default writer emitted an experimental pair")
		}
		for _, phase := range []string{retention.KindRaw, retention.KindDerived} {
			if tx.GetRaw("deletion_intent_of", phase+"\x00"+id) == nil {
				t.Fatal("default individual outcome missing")
			}
		}
		return retention.CheckMetadata(tx)
	}); err != nil {
		t.Fatal(err)
	}
	m := terminalService(t, e, terminalConfig())
	metadataSteps(t, m, 8)
	e.advance(181 * time.Second)
	if st := metadataSteps(t, m, 16); st.CompactedOutcomes != 4 || st.Tombstones != 2 {
		t.Fatalf("mixed default cleanup %+v", st)
	}
}

func TestResourceHistoryDoesNotSpendRecordOutcomeBudget(t *testing.T) {
	e, ids := terminalFixture(t, 16, true)
	// These are completed archive-resource outcomes, not record outcomes. Their
	// original object identities remain retained; this worker cannot compact them.
	if err := e.st.Update(func(tx *store.Tx) error {
		for i := 0; i < 600; i++ {
			at := e.now().Add(-time.Hour)
			in := retention.Intent{ID: contract.NewID("dl"), Kind: retention.KindSegment, Target: e.binding.Target, Subject: contract.NewID("sg"), State: contract.IntentDone, Policy: 1, CreatedAt: at, UpdatedAt: at}
			key := "\x01finished\x00" + store.TimeKey(at) + "\x00" + in.ID
			if err := tx.Put("deletion_intents", key, in); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	m := terminalService(t, e, terminalConfig())
	metadataSteps(t, m, 6)
	e.advance(181 * time.Second)
	// Both queues are due; force the legacy queue to run first. Its bounded
	// resource scan must leave the record-effect budget available to the pair.
	if err := e.st.Update(func(tx *store.Tx) error { return tx.Put("metadata_lifecycle", "paired_turn", false) }); err != nil {
		t.Fatal(err)
	}
	before, _ := m.Stats()
	want := uint64(min(32, 2*(m.Scheduling().NextBatch/2)))
	st, err := m.Step()
	if err != nil {
		t.Fatal(err)
	}
	if st.ArchiveResources == before.ArchiveResources || st.CompactedOutcomes-before.CompactedOutcomes != want || st.DirectRetired-before.DirectRetired != want/2 {
		t.Fatalf("resource scan crowded out paired work: before%+v after%+v", before, st)
	}
	if st.ArchiveResources-before.ArchiveResources > uint64(m.Scheduling().PreviousBatch) {
		t.Fatal("unbounded resource scan")
	}
	remaining := 0
	for _, id := range ids {
		if terminalPresent(t, e, id) {
			remaining++
		}
	}
	if remaining != len(ids)-int(want/2) {
		t.Fatal("record outcome budget did not match retained history")
	}
}
