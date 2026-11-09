package archive_test

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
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

func TestNativeControlBadSealDoesNotBlockHealthyIndependentOverdue(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 66) // 65 log records and one socket group
	bad, healthy := ids[0], ids[len(ids)-1]
	if err := e.st.Update(func(tx *store.Tx) error {
		raw := tx.GetRaw("records", bad)
		var record map[string]any
		if err := json.Unmarshal(raw, &record); err != nil {
			return err
		}
		record["kind"] = "tampered"
		return tx.Put("records", bad, record)
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(e.ar.Config().OverdueAfter + time.Second)
	var handler work.Handler
	for _, r := range e.ar.Runners() {
		if r.Queue == archive.QueueIndexedCustody {
			handler = r.Handle
		}
	}
	if handler == nil {
		t.Fatal("no independent native control worker")
	}
	lease, err := work.Acquire(e.st, archive.IndexedCustodyLease, "bad-seal-control", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	call := func() {
		t.Helper()
		it := e.item(archive.QueueIndexedCustody, "pending")
		if it == nil {
			t.Fatal("no control work")
		}
		_ = handler(ctx, lease, *it)
	}
	call()
	e.advance(31 * time.Second)
	call()
	if err := e.st.View(func(tx *store.Tx) error {
		c, err := archive.GetCustody(tx, healthy)
		if err != nil {
			return err
		}
		if c.State != contract.ArchiveOverdue || len(c.History) != 2 {
			t.Fatal("bad independent group blocked healthy overdue", c)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNativeBadReadyProofDoesNotBlockHealthyArchive(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	healthy := nativeReviewAdmit(t, e, "other-web", 1, 1, 3)
	e.advance(31 * time.Second)
	for range 2 {
		if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.SealEvidenceGroups(64); return err }); err != nil {
			t.Fatal(err)
		}
	}
	groups, err := e.st.NativeCustodyQueueGroups(ctx, true, 16)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, g := range groups {
		names = append(names, g.ID)
	}
	if err := e.st.SealGroupsCustody(ctx, names); err != nil {
		t.Fatal(err)
	}
	var badGroup string
	if err := e.st.Update(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err != nil {
			return err
		}
		badGroup = g.ID
		key := "head/" + badGroup
		var h map[string]any
		if err := json.Unmarshal(tx.GetRaw("group_custody_seals", key), &h); err != nil {
			return err
		}
		h["mac"] = "invalid"
		return tx.Put("group_custody_seals", key, h)
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(e.ar.Config().OverdueAfter + time.Second) // overdue failure must not bypass ready isolation
	lease := e.lease("ready-proof-isolation")
	failed := false
	for range 3 {
		if err := e.ar.Step(ctx, lease); err != nil {
			failed = true
		}
	}
	if !failed {
		t.Fatal("damaged proof was silently accepted")
	}
	if err := e.st.View(func(tx *store.Tx) error {
		c, err := archive.GetCustody(tx, healthy[0])
		if err != nil {
			return err
		}
		if c.State != contract.ArchiveCommitted {
			t.Fatal("damaged ready proof blocked independent healthy group", c)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNativeReadyCursorRotatesPastYoungScopesAcrossCalls(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	e.cfg.SegmentMaxAge = time.Minute
	e.reopen()
	nativeReviewEnable(t, e, e.ar.Config().Class)
	for i := 0; i < 4; i++ {
		nativeReviewAdmit(t, e, fmt.Sprintf("young-%d", i), i, 1, 1)
	}
	// The logical admission observations deliberately exercise clock skew:
	// later IDs must not be treated as younger simply because IDs increase.
	e.advance(-2 * time.Minute)
	good := nativeReviewAdmit(t, e, "mature", 4, 1, 1)
	e.advance(2*time.Minute + 11*time.Second)
	for range 2 {
		if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.SealEvidenceGroups(64); return err }); err != nil {
			t.Fatal(err)
		}
	}
	groups, err := e.st.NativeCustodyQueueGroups(ctx, true, 16)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, g := range groups {
		ids = append(ids, g.ID)
	}
	if err := e.st.SealGroupsCustody(ctx, ids); err != nil {
		t.Fatal(err)
	}
	lease := e.lease("rotating-ready-scopes")
	if err := e.ar.Step(ctx, lease); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		var cursor string
		_, err := tx.Get("archive_meta", "native_ready_discovery_cursor", &cursor)
		if err == nil && cursor == "" {
			t.Fatal("bounded young prefix did not persist discovery progress")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.ar.Step(ctx, lease); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		c, err := archive.GetCustody(tx, good[0])
		if err == nil && c.State != contract.ArchiveCommitted {
			t.Fatal("healthy mature scope remained hidden behind young prefix", c)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
