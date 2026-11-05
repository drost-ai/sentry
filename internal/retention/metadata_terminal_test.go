package retention_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/assessments"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

func terminalConfig() retention.MetadataConfig {
	c := retention.MetadataConfig{}
	c.Outcomes.LookupSeconds = 60
	c.Outcomes.ReceiptRetainSeconds = 180
	c.Tombstones.LookupSeconds = 60
	return c
}
func terminalService(t *testing.T, e *env, c retention.MetadataConfig) *retention.Metadata {
	t.Helper()
	m, err := retention.NewMetadata(e.st, c, []retention.ReferenceIndexer{{Name: "actions", Bucket: "actions", Index: action.IndexMetadataReferences}, {Name: "assessments", Bucket: assessments.Bucket, Index: assessments.IndexMetadataReferences}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
func terminalFixture(t *testing.T, n int, settle bool) (*env, []string) {
	t.Helper()
	e := newEnv(t)
	e.paired = true
	retention.EnableCatalogPairsForTest(e.ret)
	ids := make([]string, 0, n)
	for i := 0; i < n; i++ {
		ids = append(ids, e.commitInline(fmt.Sprintf("/terminal/%d", i), []byte("body")))
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	if settle {
		settleAll(t, e)
	}
	return e, ids
}
func terminalPresent(t *testing.T, e *env, id string) bool {
	t.Helper()
	found := false
	if err := e.st.View(func(tx *store.Tx) error { r, err := tx.MetadataRecord(id); found = r.Found; return err }); err != nil {
		t.Fatal(err)
	}
	return found
}

func TestTerminalRetirementAvoidsExpiredReceiptRoundTrip(t *testing.T) {
	e, ids := terminalFixture(t, 128, true)
	m := terminalService(t, e, terminalConfig())
	metadataSteps(t, m, 6)
	e.advance(181 * time.Second)
	before := e.st.BackendReads()
	st := metadataSteps(t, m, 10)
	t.Logf("direct%v receipts%v reads%v", st.DirectRetired, st.Receipts, e.st.BackendReads()-before)
	if st.DirectRetired != 128 || st.Tombstones != 128 || st.CompactedOutcomes != 256 || st.Receipts != 0 || st.ReceiptsExpired != 0 {
		t.Fatalf("unnecessary receipt lifecycle %+v", st)
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if terminalPresent(t, e, id) {
			t.Fatal("terminal record retained")
		}
	}
	q := contract.MetadataHistoryQuery{Target: e.binding.Target, Producer: e.binding.Producer, Epoch: e.epoch, Sequence: 1}
	h, err := m.History(e.custody, q)
	if err != nil || h.State != "retired_history" || len(h.Receipts) != 0 {
		t.Fatalf("history %+v %v", h, err)
	}
	for _, body := range [][]byte{[]byte("body"), []byte("changed")} {
		_, err := e.st.CommitRecord(e.binding, record(e.binding, e.epoch, 1, e.now(), "/terminal/0", body), e.ing.Project)
		var api *contract.APIError
		if !errors.As(err, &api) || api.Code != contract.ErrReplayBelowFloor {
			t.Fatalf("replay reopened history: %v", err)
		}
	}
	// The diagnostic subset survives an older reader rewriting only known
	// fields of the stats row; the authoritative lifetime count is separate.
	if err := e.st.Update(func(tx *store.Tx) error {
		var raw map[string]json.RawMessage
		if _, err := tx.Get("metadata_lifecycle", "stats", &raw); err != nil {
			return err
		}
		delete(raw, "direct_retired_records")
		return tx.Put("metadata_lifecycle", "stats", raw)
	}); err != nil {
		t.Fatal(err)
	}
	e.reopen()
	m = terminalService(t, e, terminalConfig())
	st, err = m.Stats()
	if err != nil || st.DirectRetired != 128 {
		t.Fatalf("restart counters %+v %v", st, err)
	}
}

func TestTerminalRetirementKeepsEveryConfiguredHorizon(t *testing.T) {
	for _, which := range []string{"outcomes-zero", "receipts-zero", "tombstones-zero", "receipt-not-yet", "outcome-not-yet", "tombstone-not-yet"} {
		t.Run(which, func(t *testing.T) {
			e, ids := terminalFixture(t, 1, true)
			c := terminalConfig()
			advance := 181 * time.Second
			switch which {
			case "outcomes-zero":
				c.Outcomes.LookupSeconds = 0
				c.Tombstones.LookupSeconds = 0
			case "receipts-zero":
				c.Outcomes.ReceiptRetainSeconds = 0
			case "tombstones-zero":
				c.Tombstones.LookupSeconds = 0
			case "receipt-not-yet":
				advance = 180*time.Second - time.Nanosecond
			case "outcome-not-yet":
				c.Outcomes.LookupSeconds = 240
			case "tombstone-not-yet":
				c.Tombstones.LookupSeconds = 240
			}
			m := terminalService(t, e, c)
			metadataSteps(t, m, 6)
			e.advance(advance)
			st := metadataSteps(t, m, 8)
			if st.DirectRetired != 0 {
				t.Fatalf("shortcut crossed horizon: %+v", st)
			}
			if which == "receipt-not-yet" || which == "receipts-zero" {
				if len(receipts(t, e)) != 2 {
					t.Fatal("promised receipts missing")
				}
			} else if !terminalPresent(t, e, ids[0]) {
				t.Fatal("promised record removed")
			}
		})
	}
}

func TestTerminalRetirementKeepsProtectedAndUnsettledHistory(t *testing.T) {
	for _, which := range []string{"unsettled", "assessment", "incident", "hold", "claim", "mark", "custody"} {
		t.Run(which, func(t *testing.T) {
			e, ids := terminalFixture(t, 1, which != "unsettled")
			id := ids[0]
			if err := e.st.Update(func(tx *store.Tx) error {
				switch which {
				case "assessment":
					return tx.ProtectEvidence("assessment", contract.NewID("as"), e.binding.Target, []string{id})
				case "incident":
					return tx.PutRaw("incident_by_evidence", id, []byte(contract.NewID("in")))
				case "hold":
					return tx.PutRaw("held", id+"\x00"+contract.NewID("hd"), nil)
				case "claim":
					return tx.PutRaw("preservation_claims", id+"\x00"+contract.NewID("pv"), nil)
				case "mark":
					return tx.PutRaw("preserved_marks", id, nil)
				case "custody":
					return tx.Put("custody", id, archive.Custody{EvidenceID: id, Target: e.binding.Target, State: contract.ArchiveCommitted})
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			m := terminalService(t, e, terminalConfig())
			metadataSteps(t, m, 6)
			e.advance(181 * time.Second)
			st := metadataSteps(t, m, 8)
			if st.DirectRetired != 0 || !terminalPresent(t, e, id) {
				t.Fatalf("removed required history: %+v", st)
			}
		})
	}
}

func TestTerminalRetirementRollbackAndCursorBoundaries(t *testing.T) {
	e, ids := terminalFixture(t, 300, true)
	m := terminalService(t, e, terminalConfig())
	metadataSteps(t, m, 6)
	e.advance(181 * time.Second)
	abort := errors.New("abort terminal retirement")
	m.BeforeCommit = func() error { return abort }
	if _, err := m.Step(); !errors.Is(err, abort) {
		t.Fatal(err)
	}
	st, err := m.Stats()
	if err != nil || st.DirectRetired != 0 || st.CompactedOutcomes != 0 {
		t.Fatalf("aborted progress %+v %v", st, err)
	}
	for _, id := range ids {
		if !terminalPresent(t, e, id) {
			t.Fatal("aborted deletion escaped")
		}
	}
	m.BeforeCommit = nil
	var prior retention.MetadataStats
	for n := 0; n < 64; n++ {
		st, err = m.Step()
		if err != nil {
			t.Fatal(err)
		}
		if st.CompactedOutcomes-prior.CompactedOutcomes > uint64(m.Scheduling().PreviousBatch) {
			t.Fatal("paired retirement exceeded outcome batch budget")
		}
		prior = st
		if st.Tombstones == 300 {
			break
		}
	}
	if st.Tombstones != 300 || st.CompactedOutcomes != 600 || st.DirectRetired == 0 {
		t.Fatalf("cursor skipped records: %+v", st)
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if terminalPresent(t, e, id) {
			t.Fatal("cursor left an unprocessed record")
		}
	}
}

func TestTerminalRetirementDoesNotDiscardCancelledHistory(t *testing.T) {
	e, ids := terminalFixture(t, 1, true)
	id := ids[0]
	if err := e.st.Update(func(tx *store.Tx) error {
		in := retention.Intent{ID: contract.NewID("dl"), Kind: retention.KindRaw, Target: e.binding.Target, Subject: id, State: contract.IntentCancelled, Policy: 1, CreatedAt: e.now(), UpdatedAt: e.now()}
		// A genuine additional legacy outcome; index migration counts it.
		return tx.Put("deletion_intents", in.ID, in)
	}); err != nil {
		t.Fatal(err)
	}
	m := terminalService(t, e, terminalConfig())
	metadataSteps(t, m, 6)
	e.advance(181 * time.Second)
	st := metadataSteps(t, m, 12)
	if st.DirectRetired != 0 || st.CompactedOutcomes != 3 || st.Receipts != 3 || st.Tombstones != 1 {
		t.Fatalf("cancelled outcome was bypassed: %+v", st)
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
}

func TestTerminalRetirementRespectsUnprocessedConsumer(t *testing.T) {
	e, ids := terminalFixture(t, 1, true)
	e.protected = []string{"terminal-reader"}
	e.reopen()
	m := terminalService(t, e, terminalConfig())
	metadataSteps(t, m, 6)
	e.advance(181 * time.Second)
	if st := metadataSteps(t, m, 8); st.DirectRetired != 0 || !terminalPresent(t, e, ids[0]) {
		t.Fatalf("pending consumer lost input metadata %+v", st)
	}
	if err := e.st.Update(func(tx *store.Tx) error { head, _ := tx.Head(); return tx.SetCheckpoint("terminal-reader", head) }); err != nil {
		t.Fatal(err)
	}
	if st := metadataSteps(t, m, 8); st.DirectRetired != 1 {
		t.Fatalf("completed consumer still blocks %+v", st)
	}
}

func TestTerminalRetirementRejectsInconsistentProofWithoutMutation(t *testing.T) {
	for _, which := range []string{"missing-intent", "wrong-subject", "wrong-target", "wrong-key", "envelope", "queue", "unfinished"} {
		t.Run(which, func(t *testing.T) {
			e, ids := terminalFixture(t, 1, true)
			legacyCatalogOutcomes(t, e, ids) // this test deliberately corrupts individual schema-8 rows
			m := terminalService(t, e, terminalConfig())
			metadataSteps(t, m, 6)
			e.advance(181 * time.Second)
			id := ids[0]
			if err := e.st.Update(func(tx *store.Tx) error {
				alias := "derived\x00" + id
				key := string(tx.GetRaw("deletion_intent_of", alias))
				var in retention.Intent
				if _, err := tx.Get("deletion_intents", key, &in); err != nil {
					return err
				}
				switch which {
				case "missing-intent":
					return tx.Delete("deletion_intents", key)
				case "wrong-subject":
					in.Subject = contract.EvidenceIdentity{Installation: inst, Target: e.binding.Target, Producer: e.binding.Producer, Epoch: e.epoch, Sequence: 999}.EvidenceID()
				case "wrong-target":
					in.Target = "other-target"
				case "wrong-key":
					in.ID = contract.NewID("dl")
				case "envelope":
					return tx.PutRaw("record_envelopes", id, []byte("must-not-remove"))
				case "queue":
					r, err := tx.MetadataRecord(id)
					if err != nil {
						return err
					}
					return tx.PutRaw("metadata_tombstone_due", store.TimeKey(*r.DerivedExpiredAt)+"\x00"+id, []byte(r.Target))
				case "unfinished":
					in.State = contract.IntentDispatched
				}
				return tx.Put("deletion_intents", key, in)
			}); err != nil {
				t.Fatal(err)
			}
			before, err := m.Stats()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.Step(); err == nil {
				t.Fatal("inconsistent deletion proof accepted")
			}
			after, err := m.Stats()
			if err != nil || before != after || !terminalPresent(t, e, id) {
				t.Fatalf("failed step changed persisted state before%+v after%+v err%v", before, after, err)
			}
		})
	}
}

func TestTerminalRetirementKeepsRecentCounterpartReceipt(t *testing.T) {
	e, ids := terminalFixture(t, 1, true)
	legacyCatalogOutcomes(t, e, ids) // this test deliberately corrupts individual schema-8 rows
	m := terminalService(t, e, terminalConfig())
	metadataSteps(t, m, 6)
	e.advance(181 * time.Second)
	id := ids[0]
	if err := e.st.Update(func(tx *store.Tx) error {
		alias := "derived\x00" + id
		old := string(tx.GetRaw("deletion_intent_of", alias))
		var in retention.Intent
		if _, err := tx.Get("deletion_intents", old, &in); err != nil {
			return err
		}
		in.UpdatedAt = e.now().Add(-120 * time.Second)
		key := "\x01finished\x00" + store.TimeKey(in.UpdatedAt) + "\x00" + in.ID
		if err := tx.Delete("deletion_intents", old); err != nil {
			return err
		}
		if err := tx.Put("deletion_intents", key, in); err != nil {
			return err
		}
		return tx.PutRaw("deletion_intent_of", alias, []byte(key))
	}); err != nil {
		t.Fatal(err)
	}
	st := metadataSteps(t, m, 10)
	if st.DirectRetired != 0 || st.CompactedOutcomes != 2 {
		t.Fatalf("recent counterpart bypassed %+v", st)
	}
	rs := receipts(t, e)
	if len(rs) != 1 || rs[0].Phase != retention.KindDerived {
		t.Fatalf("recent receipt not retained %+v", rs)
	}
}

func TestTerminalRetirementAndNewReferenceSerialize(t *testing.T) {
	if os.Getenv("SENTRY_TEST_CATALOG") != "postgresql" || os.Getenv("SENTRY_TEST_WRITER_LANES") != "3" {
		t.Skip("real overlapping PostgreSQL writers")
	}
	e, ids := terminalFixture(t, 1, true)
	id := ids[0]
	m := terminalService(t, e, terminalConfig())
	metadataSteps(t, m, 6)
	e.advance(181 * time.Second)
	ready, release, referenceReady := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once, signal, closeRelease sync.Once
	m.BeforeCommit = func() error { once.Do(func() { close(ready); <-release }); return nil }
	defer closeRelease.Do(func() { close(release) })
	gc := make(chan error, 1)
	go func() { _, err := m.Step(); gc <- err }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("retirement did not reach commit")
	}
	gone := errors.New("record retired before new reference")
	ref := make(chan error, 1)
	go func() {
		ref <- e.st.Update(func(tx *store.Tx) error {
			r, err := tx.MetadataRecord(id)
			if err != nil {
				return err
			}
			if !r.Found {
				return gone
			}
			if err := tx.ProtectEvidence("assessment", contract.NewID("as"), e.binding.Target, []string{id}); err != nil {
				return err
			}
			signal.Do(func() { close(referenceReady) })
			return nil
		})
	}()
	select {
	case <-referenceReady:
	case <-time.After(5 * time.Second):
		t.Fatal("reference did not overlap retirement")
	}
	closeRelease.Do(func() { close(release) })
	if err := <-gc; err != nil {
		t.Fatal(err)
	}
	refErr := <-ref
	if refErr != nil && !errors.Is(refErr, gone) {
		t.Fatal(refErr)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		r, err := tx.MetadataRecord(id)
		if err != nil {
			return err
		}
		protected, err := tx.MetadataReferenced(id)
		if err != nil {
			return err
		}
		if protected && !r.Found {
			t.Fatal("committed reference points to retired metadata")
		}
		if refErr == nil && (!protected || !r.Found) {
			t.Fatal("successful reference was lost")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// The ordinary path creates receipts while they are promised, then expires
// them. A delayed maintenance pass may fuse those transitions, but both must
// expose the same history, counters and replay fence at the same final time.
func TestTerminalRetirementMatchesOrdinaryLifecycle(t *testing.T) {
	const count = 96
	type result struct {
		history   []contract.MetadataHistory
		records   []store.MetadataRecord
		completed uint64
	}
	var results []result
	for _, mode := range []struct{ delayed, legacy bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		delayed := mode.delayed
		e, ids := terminalFixture(t, count, true)
		if mode.legacy {
			legacyCatalogOutcomes(t, e, ids)
		}
		if err := e.st.Update(func(tx *store.Tx) error {
			for i, id := range ids {
				if i%17 == 0 {
					if err := tx.ProtectEvidence("assessment", "comparison-reference", e.binding.Target, []string{id}); err != nil {
						return err
					}
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		m := terminalService(t, e, terminalConfig())
		metadataSteps(t, m, 6)
		if delayed {
			e.advance(181 * time.Second)
		} else {
			e.advance(61 * time.Second)
			mid := metadataSteps(t, m, 16)
			if mid.Receipts == 0 || mid.ReceiptsExpired != 0 || mid.DirectRetired != 0 {
				t.Fatalf("ordinary receipt lifecycle not exercised: %+v", mid)
			}
			e.advance(120 * time.Second)
		}
		stats := metadataSteps(t, m, 16)
		if stats.CompactedOutcomes != 180 || stats.Tombstones != 90 || len(receipts(t, e)) != 0 {
			t.Fatalf("incomplete lifecycle, delayed=%v: %+v", delayed, stats)
		}
		if delayed && (stats.DirectRetired != 90 || stats.Receipts != 0) {
			t.Fatalf("shortcut not exercised: %+v", stats)
		}
		if !delayed && stats.ReceiptsExpired != stats.Receipts {
			t.Fatalf("receipts not expired: %+v", stats)
		}
		var got result
		for i, id := range ids {
			h, err := m.History(e.custody, contract.MetadataHistoryQuery{Target: e.binding.Target, Producer: e.binding.Producer, Epoch: e.epoch, Sequence: uint64(i + 1)})
			if err != nil {
				t.Fatal(err)
			}
			got.history = append(got.history, h)
			if err := e.st.View(func(tx *store.Tx) error {
				r, err := tx.MetadataRecord(id)
				got.records = append(got.records, r)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if i%17 != 0 {
				_, err := e.st.CommitRecord(e.binding, record(e.binding, e.epoch, uint64(i+1), e.now(), "/changed", []byte("changed")), e.ing.Project)
				var api *contract.APIError
				if !errors.As(err, &api) || api.Code != contract.ErrReplayBelowFloor {
					t.Fatalf("history reopened: %v", err)
				}
			}
		}
		if err := e.st.View(func(tx *store.Tx) error {
			if _, err := tx.Get("metadata_lifecycle", "compacted/"+e.binding.Target+"\x00"+contract.IntentDone, &got.completed); err != nil {
				return err
			}
			return retention.CheckMetadata(tx)
		}); err != nil {
			t.Fatal(err)
		}
		if got.completed != 180 {
			t.Fatalf("lifetime outcomes lost: %d", got.completed)
		}
		results = append(results, got)
	}
	for i := 1; i < len(results); i++ {
		if !reflect.DeepEqual(results[0], results[i]) {
			t.Fatalf("representation/lifecycle %d changed retained semantics:\nbaseline: %+v\nvariant: %+v", i, results[0], results[i])
		}
	}
}
