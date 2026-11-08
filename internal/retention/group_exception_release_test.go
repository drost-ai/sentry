package retention_test

import (
	"errors"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"sort"
	"testing"
	"time"
)

// An earlier group can be extracted after a later exception has advanced the
// ordinary sensor cursor. Release must revisit that copy without resetting the
// whole target or dropping a different hold's ownership.
func TestLateExtractedGroupHoldReleaseReentersOrdinaryRetention(t *testing.T) {
	for _, mode := range []string{"copy_discovery", "released_hold_retry", "claim_release", "copy_abort"} {
		t.Run(mode, func(t *testing.T) { lateExtractedOwnerRelease(t, mode) })
	}
}
func lateExtractedOwnerRelease(t *testing.T, mode string) {
	e := newEnv(t)
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{BucketSeconds: 1, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 256, MaxRecords: 1, MaxSources: 8, MaxProtectedRecords: 16, MaxProtectedBytes: 16 << 20}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	e.apply(e.spec(time.Minute, time.Minute))
	_, _, ids := costSensors(t, e, 2)
	sort.Strings(ids)
	early, later := ids[0], ids[1]
	hold := func(id, key string) contract.Hold {
		h, err := e.ret.PlaceHold(e.custody, contract.HoldRequest{Target: e.binding.Target, EvidenceIDs: []string{id}, Reason: "cursor regression", IdempotencyKey: key})
		if err != nil || len(h.Records) != 1 || h.Records[0].Outcome != "held" {
			t.Fatal(h, err)
		}
		return h
	}
	h1 := hold(early, "late-copy-first-hold")
	h2 := hold(early, "late-copy-second-hold")
	if mode == "claim_release" {
		if err := e.st.Update(func(tx *store.Tx) error {
			ok, why, err := retention.Claim(tx, early, "late-claim")
			if err == nil && !ok {
				t.Fatal("claim refused", why)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	hold(later, "later-copy-other-hold")
	groups := map[string]string{}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			g, err := tx.EvidenceGroupFor(id)
			if err != nil {
				return err
			}
			groups[id] = g.ID
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if groups[early] == groups[later] {
		t.Fatal("fixture did not create independent groups")
	}
	e.archiveAll()
	for _, id := range ids {
		for range 2 {
			if err := e.st.Update(func(tx *store.Tx) error { return tx.SealEvidenceGroup(groups[id]) }); err != nil {
				t.Fatal(err)
			}
		}
	}
	e.advance(65 * time.Second)
	retire := func(id string) {
		t.Helper()
		var raw uint64
		for range 3 {
			if err := e.st.Update(func(tx *store.Tx) error {
				out, err := tx.RetireEvidenceGroup(groups[id], func(*store.Tx) error { return nil })
				raw += out.Raw
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if raw > 0 {
				break
			}
			e.archiveAll()
		}
		if raw != 1 {
			t.Fatal("raw group did not extract its protected member", id, raw)
		}
	}
	readErr := func(id string) error { _, _, err := e.st.RawSensorRecord(id); return err }
	retire(later)
	e.run()
	if mode == "copy_abort" {
		sentinel := errors.New("abort after exception discovery")
		failed := false
		for range 3 {
			err := e.st.Update(func(tx *store.Tx) error {
				out, err := tx.RetireEvidenceGroup(groups[early], func(*store.Tx) error { return nil })
				if err != nil {
					return err
				}
				if out.Raw == 1 {
					return sentinel
				}
				return nil
			})
			if errors.Is(err, sentinel) {
				failed = true
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			e.archiveAll()
		}
		if !failed {
			t.Fatal("copy did not reach rollback boundary")
		}
		if err := e.st.View(func(tx *store.Tx) error {
			f, err := tx.RecordFacts(early)
			if err != nil {
				return err
			}
			if f.Group != groups[early] {
				t.Fatal("aborted extraction escaped", f)
			}
			for _, phase := range []string{"raw", "derived"} {
				if tx.GetRaw("retention_deferred", e.binding.Target+"\x00"+phase+"\x00"+early) != nil {
					t.Fatal("aborted discovery marker escaped")
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	retire(early)
	if err := e.st.View(func(tx *store.Tx) error {
		for _, phase := range []string{"raw", "derived"} {
			if tx.GetRaw("retention_deferred", e.binding.Target+"\x00"+phase+"\x00"+early) == nil {
				t.Fatalf("extraction omitted %s rediscovery marker", phase)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.run()
	if err := readErr(early); err != nil {
		t.Fatal("protected early record not readable", err)
	}
	release := func(h contract.Hold) {
		t.Helper()
		if _, err := e.ret.ReleaseHold(e.custody, h.HoldID, contract.ReleaseHoldRequest{Reason: "finish regression"}); err != nil {
			t.Fatal(err)
		}
		e.run()
	}
	release(h1)
	if err := readErr(early); err != nil {
		t.Fatal("second hold lost raw", err)
	}
	if mode == "released_hold_retry" {
		// Emulate the old writer's completed release without rediscovery. The
		// replay must repair discovery, not create another release or owner.
		if err := e.st.Update(func(tx *store.Tx) error {
			h2.State = "released"
			if err := tx.Put("holds", h2.HoldID, h2); err != nil {
				return err
			}
			if err := tx.Delete("held", early+"\x00"+h2.HoldID); err != nil {
				return err
			}
			if err := tx.ReleaseGroupEvidence(early, "hold", h2.HoldID); err != nil {
				return err
			}
			for _, phase := range []string{"raw", "derived"} {
				if err := tx.Delete("retention_deferred", e.binding.Target+"\x00"+phase+"\x00"+early); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		release(h2)
	} else {
		release(h2)
	}
	if mode == "claim_release" {
		if err := readErr(early); err != nil {
			t.Fatal("claim protection lost", err)
		}
		if err := e.st.Update(func(tx *store.Tx) error {
			for _, phase := range []string{"raw", "derived"} {
				if err := tx.Delete("retention_deferred", e.binding.Target+"\x00"+phase+"\x00"+early); err != nil {
					return err
				}
			}
			return retention.ReleaseClaim(tx, early, "late-claim")
		}); err != nil {
			t.Fatal(err)
		}
		e.run()
	}
	if err := readErr(early); !errors.Is(err, store.ErrExpired) {
		t.Fatalf("released behind-cursor exception never expired: %v", err)
	}
	if err := readErr(later); err != nil {
		t.Fatal("unreleased later owner lost raw", err)
	}
}
