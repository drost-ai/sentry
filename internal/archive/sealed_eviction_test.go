package archive_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func TestNativeAutomaticGroupEvictionKeepsColdEvidenceWithoutOrdinaryRows(t *testing.T) {
	for _, shared := range []bool{false, true} {
		for _, metadata := range []bool{false, true} {
			t.Run(map[bool]string{false: "split", true: "shared-option/native-split"}[shared]+map[bool]string{false: "/no-owner", true: "/late-metadata"}[metadata], func(t *testing.T) { nativeAutomaticEvictionJourney(t, shared, metadata) })
		}
	}
}
func nativeAutomaticEvictionJourney(t *testing.T, shared, metadata bool) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	e.cfg.EvictLocalAfter = time.Second
	e.shared = shared
	e.reopen()
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	want := map[string][]byte{}
	var group string
	if err := e.st.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err != nil {
			return err
		}
		group = g.ID
		for _, id := range ids {
			raw, err := tx.RecordEnvelope(id)
			if err != nil {
				return err
			}
			want[id] = bytes.Clone(raw)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(31 * time.Second)
	lease := e.lease("native-group-eviction-archive")
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.st.View(func(tx *store.Tx) error {
		stats, err := work.Stats(tx, archive.QueueEvict, e.now(), 100)
		if err != nil {
			return err
		}
		if stats.Depth != 1 {
			t.Fatal("expected one group job, not per-member work", stats.Depth)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(2 * time.Second)
	evictLease, err := work.Acquire(e.st, archive.EvictorLease, "native-group-eviction", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	item := e.item(archive.QueueEvict, "group/"+group)
	if item == nil {
		t.Fatal("no group eviction work")
	}
	if err := e.ar.Evict(ctx, evictLease, *item); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroup(group)
		if err != nil {
			return err
		}
		if g.RawEvictedAt == nil || g.RawRetiredAt != nil || !g.RawCollected {
			t.Fatal("eviction falsely expired evidence or failed collection", g)
		}
		for _, id := range ids {
			local, at, err := tx.LocalCopy(id)
			if err != nil {
				return err
			}
			if local || at == nil {
				t.Fatal("native bytes remain local", id)
			}
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return err
			}
			if c.State != contract.ArchiveCommitted || len(c.History) != 2 {
				t.Fatal("eviction altered custody history", c)
			}
		}
		return tx.ForEach("custody", "", "", func(string, []byte) error { t.Fatal("group eviction materialized ordinary native rows"); return nil })
	}); err != nil {
		t.Fatal(err)
	}
	cold := archive.NewCold(e.st, e.reader, e.kp)
	defer cold.Purge()
	for _, id := range ids {
		raw, err := cold.Envelope(ctx, id)
		if err != nil || !bytes.Equal(raw, want[id]) {
			t.Fatal("evicted evidence not readable", id, err)
		}
	}
	// Proper retention still expires access later, even when the raw physical
	// slot was already reclaimed by the local-only eviction protocol.
	if metadata {
		if err := e.st.Update(func(tx *store.Tx) error { return tx.ProtectGroupEvidence(ids[0], "citation", "after-eviction", false) }); err != nil {
			t.Fatal(err)
		}
	}
	e.advance(70 * time.Second)
	retired := false
	for range 3 {
		if err := e.st.Update(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
			retired = err == nil && out.Raw == 3
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if retired {
			break
		}
	}
	if !retired {
		t.Fatal("raw retention did not advance after bounded preparation")
	}
	if err := e.st.View(func(tx *store.Tx) error {
		_, err := tx.RecordEnvelope(ids[0])
		if !errors.Is(err, store.ErrExpired) {
			t.Fatal("retention failed to expire evicted raw", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNativeRetentionCancelsEvictionBeyondItsHistoryHorizon(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	e.cfg.EvictLocalAfter = time.Hour
	e.reopen()
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	e.advance(31 * time.Second)
	lease := e.lease("native-late-eviction")
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	var group string
	if err := e.st.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err == nil {
			group = g.ID
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	captured := e.item(archive.QueueEvict, "group/"+group)
	if captured == nil {
		t.Fatal("fixture has no later eviction job")
	}
	e.advance(70 * time.Second)
	if err := e.st.Update(func(tx *store.Tx) error {
		out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		if err == nil && out.Raw != 3 {
			t.Fatal("fixture did not reach raw expiry", out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if current := e.item(archive.QueueEvict, captured.Key); current != nil {
		t.Fatal("retired group retained a later eviction job", current)
	}
	evictLease, err := work.Acquire(e.st, archive.EvictorLease, "late-captured-eviction", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.ar.Evict(ctx, evictLease, *captured); !errors.Is(err, work.ErrItemChanged) {
		t.Fatal("cancelled captured job retained authority", err)
	}
}
