package archive_test

import (
	"encoding/json"
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

func TestArchiveWholeStepClaimAndPublicationCost(t *testing.T) {
	var segments []archive.SegmentTrace
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Second, SegmentMaxRecords: 256, IndexedWork: true, Trace: func(s archive.SegmentTrace) { segments = append(segments, s) }})
	if err := e.st.ConfigureEvidenceGroups(store.GroupRetention{JournalSeconds: 600, HistorySeconds: 600, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 1024, MaxProtectedBytes: 128 << 20}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.EnableGroupKeyRouting(); err != nil {
		t.Fatal(err)
	}
	e.ar.EnableGroupSummariesExperiment()
	e.ar.EnablePlacementHintsExperiment()
	ids := sensorArchiveRecords(t, e, 1024)
	e.advance(2 * time.Second)
	writerdiag.Enable(true)
	writerdiag.Reset()
	defer writerdiag.Enable(false)
	var memoryBefore, memoryAfter runtime.MemStats
	runtime.ReadMemStats(&memoryBefore)
	began := time.Now()
	err := e.step(e.lease("archive-operation-cost"))
	elapsed := time.Since(began)
	runtime.ReadMemStats(&memoryAfter)
	snap := writerdiag.Take()
	writerdiag.Enable(false)
	if err != nil {
		t.Fatal(err)
	}
	claims, publications := 0, 0
	for _, p := range snap.Phases {
		if p.Class != writerdiag.ClassArchive {
			continue
		}
		switch p.Phase {
		case writerdiag.PhaseArchiveClaimCommitted:
			claims += int(p.N)
		case writerdiag.PhaseArchivePublishCommitted:
			publications += int(p.N)
		case writerdiag.PhaseArchiveClaimFailed, writerdiag.PhaseArchivePublishFailed:
			t.Fatalf("unexpected failed operation: %+v", p)
		}
	}
	if claims == 0 || publications != 4 {
		t.Fatalf("missing operation costs: claims=%d publications=%d", claims, publications)
	}
	for _, id := range ids {
		if c := e.custody(id); c == nil || c.State != contract.ArchiveCommitted {
			t.Fatalf("uncommitted %s: %+v", id, c)
		}
	}
	raw, err := json.Marshal(struct {
		Members          int
		ElapsedNS        int64
		GoAllocatedBytes uint64
		GoAllocations    uint64
		Segments         []archive.SegmentTrace
		Snapshot         writerdiag.Snapshot
	}{len(ids), elapsed.Nanoseconds(), memoryAfter.TotalAlloc - memoryBefore.TotalAlloc, memoryAfter.Mallocs - memoryBefore.Mallocs, segments, snap})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("whole_archive_step_cost=%s", raw)
}

func TestArchiveFailedClaimIsNotCommittedCost(t *testing.T) {
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Second, IndexedWork: true})
	ids := sensorArchiveRecords(t, e, 3)
	e.advance(2 * time.Second)
	failure := errors.New("failed claim control")
	e.ar.Faults = &archive.Faults{AfterIndexedScan: func() error { return failure }}
	writerdiag.Enable(true)
	writerdiag.Reset()
	defer writerdiag.Enable(false)
	stepErr := e.step(e.lease("failed-claim-cost"))
	snap := writerdiag.Take()
	writerdiag.Enable(false)
	if !errors.Is(stepErr, failure) {
		t.Fatalf("diagnostics changed claim error: %v", stepErr)
	}
	failed := false
	for _, p := range snap.Phases {
		if p.Class != writerdiag.ClassArchive {
			continue
		}
		if p.Phase == writerdiag.PhaseArchiveClaimCommitted || p.Phase == writerdiag.PhaseArchivePublishCommitted {
			t.Fatalf("failed claim credited as committed: %+v", p)
		}
		if p.Phase == writerdiag.PhaseArchiveClaimFailed {
			failed = true
		}
	}
	if !failed {
		t.Fatal("failed claim cost absent")
	}
	for _, id := range ids {
		if c := e.custody(id); c == nil || c.State != contract.ArchivePending || c.SegmentID != "" {
			t.Fatalf("failed claim changed custody: %+v", c)
		}
	}
}
