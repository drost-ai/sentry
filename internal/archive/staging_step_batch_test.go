package archive_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func TestStepCancellationAfterLastPublicationRetainsTerminalCleanup(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	stepCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.cfg.Trace = func(trace archive.SegmentTrace) {
		traces = append(traces, trace)
		if len(traces) == 2 {
			cancel()
		}
	}
	e.reopen()
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	http := e.commit("/cancel-after-last-publication", []byte("HTTP bytes remain authoritative"))
	e.advance(31 * time.Second)
	for range 2 {
		if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.SealEvidenceGroups(64); return err }); err != nil {
			t.Fatal(err)
		}
	}
	syncs := 0
	e.ar.Faults = &archive.Faults{BeforeStagingDirectorySync: func() error { syncs++; return nil }}
	if err := e.ar.Step(stepCtx, e.lease("cancel-after-publications")); !errors.Is(err, context.Canceled) {
		t.Fatal("Step reported success after cancelling before paid cleanup", err)
	}
	if len(traces) != 2 || syncs != 0 {
		t.Fatal("cancellation boundary was not after both real publications", len(traces), syncs)
	}
	for _, trace := range traces {
		if _, err := os.Stat(filepath.Join(e.ar.Config().StagingDir, trace.SegmentID+".dsa")); err != nil {
			t.Fatal("cancelled Step removed terminal scratch", err)
		}
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, trace := range traces {
			item, err := work.Get(tx, archive.QueueSegments, trace.SegmentID)
			if err != nil {
				return err
			}
			if item == nil || tx.GetRaw("archive_active", trace.SegmentID) == nil {
				t.Fatal("cancelled Step lost its terminal cleanup obligation", item)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range append(ids, http) {
		if c := e.custody(id); c == nil || c.State != contract.ArchiveCommitted {
			t.Fatal("cancellation reinterpreted durable publication", id, c)
		}
	}
}

// Both real objects are created AFTER Step's initial due-work query. Cleanup
// must batch native publication with indexed HTTP publication before returning.
func TestStepPaysForNewNativeAndIndexedTerminalCleanupTogether(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
	http := e.commit("/batched-terminal-http", []byte("HTTP body must remain after scratch cleanup"))
	e.advance(31 * time.Second)
	for range 2 {
		if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.SealEvidenceGroups(64); return err }); err != nil {
			t.Fatal(err)
		}
	}
	syncs := 0
	e.ar.Faults = &archive.Faults{BeforeStagingDirectorySync: func() error {
		syncs++
		if len(traces) != 2 {
			return fmt.Errorf("barrier preceded both real publications: traces%d", len(traces))
		}
		return e.st.View(func(tx *store.Tx) error {
			for _, trace := range traces {
				segment, err := archive.GetSegment(tx, trace.SegmentID)
				if err != nil {
					return err
				}
				item, err := work.Get(tx, archive.QueueSegments, trace.SegmentID)
				if err != nil {
					return err
				}
				if segment == nil || segment.State != archive.StateCommitted || item == nil || tx.GetRaw("archive_active", trace.SegmentID) == nil {
					return fmt.Errorf("publication lost terminal cleanup obligation before barrier")
				}
			}
			return nil
		})
	}}
	lease := e.lease("step-terminal-batch")
	if err := e.ar.Step(ctx, lease); err != nil {
		t.Fatal(err)
	}
	if len(traces) != 2 || syncs != 1 {
		t.Fatal("new native and indexed terminal effects were not paid in one Step batch", len(traces), syncs)
	}
	for _, id := range append(ids, http) {
		if c := e.custody(id); c == nil || c.State != contract.ArchiveCommitted {
			t.Fatal("cleanup changed custody", id, c)
		}
	}
	for _, trace := range traces {
		if _, err := os.Stat(filepath.Join(e.ar.Config().StagingDir, trace.SegmentID+".dsa")); !os.IsNotExist(err) {
			t.Fatal("Step returned before new terminal cleanup", err)
		}
	}
	if err := e.st.View(func(tx *store.Tx) error {
		for _, trace := range traces {
			item, err := work.Get(tx, archive.QueueSegments, trace.SegmentID)
			if err != nil {
				return err
			}
			if item != nil || tx.GetRaw("archive_active", trace.SegmentID) != nil {
				t.Fatal("Step shifted cleanup beyond its paid return", item)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.st.RawRecord(http); err != nil {
		t.Fatal("HTTP bytes changed", err)
	}
	for _, id := range ids {
		if _, _, err := e.st.RawSensorRecord(id); err != nil {
			t.Fatal("native bytes changed", err)
		}
	}
}
