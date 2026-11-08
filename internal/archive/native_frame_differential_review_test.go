package archive_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/ingest"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

var reviewFramePublicationAbort = errors.New("review abort after all publication SQL writes")

type reviewFrameCaptureBackend struct {
	catalog.Backend
	segment             string
	captured            map[string]map[string]string
	captures            int
	mode                string
	publicationAttempts int
	betweenAttempts     func() error
}

func (b *reviewFrameCaptureBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	if b.mode == "retry" {
		b.mode = "retry_first"
		err := b.Update(ctx, fn)
		if !errors.Is(err, reviewFramePublicationAbort) {
			return err
		}
		b.mode = "commit"
		if b.betweenAttempts != nil {
			if err := b.betweenAttempts(); err != nil {
				return err
			}
		}
		return b.Update(ctx, fn)
	}
	wasPublication := false
	err := b.Backend.Update(ctx, func(tx catalog.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		if b.segment == "" {
			return nil
		}
		raw, err := tx.Get("archive_segments", []byte(b.segment))
		if err != nil {
			return err
		}
		var header struct {
			State string `json:"state"`
		}
		if json.Unmarshal(raw, &header) != nil || header.State != archive.StateCommitted {
			return nil
		}
		wasPublication = true
		b.publicationAttempts++
		if b.mode == "retry_first" {
			return reviewFramePublicationAbort
		}
		if b.mode == "commit" || b.mode == "unknown" {
			return nil
		}
		out := map[string]map[string]string{}
		for _, bucket := range []string{"archive_segments", "archive_active", "custody", "custody_pending", "custody_exceptions", "archive_legacy_refs", "evidence_group_archive_segments", "evidence_groups", "journal", "journal_by_recorded_time", "journal_groups", "sensor_observations", "observations", "work_items", "work_due"} {
			rows := map[string]string{}
			if grouped, ok := tx.(catalog.GroupTx); ok {
				if err := grouped.ScanGrouped(bucket, catalog.ScanOptions{}, func(_ string, k, v []byte) error { rows[string(k)] = string(v); return nil }); err != nil {
					return err
				}
			}
			if err := tx.Scan(bucket, catalog.ScanOptions{}, func(k, v []byte) error { rows[string(k)] = string(v); return nil }); err != nil {
				return err
			}
			out[bucket] = rows
		}
		out["#counters"] = map[string]string{}
		for _, name := range []string{"journal", "journal_value_bytes", "journal_groups"} {
			v, err := tx.Counter(name)
			if err != nil {
				return err
			}
			out["#counters"][name] = fmt.Sprint(v)
		}
		b.captured = out
		b.captures++
		return reviewFramePublicationAbort
	})
	if err == nil && wasPublication && b.mode == "unknown" {
		return reviewFramePublicationAbort // durability succeeded; only reply is lost
	}
	return err
}

func reviewFrameReopen(t *testing.T, e *env) *reviewFrameCaptureBackend {
	t.Helper()
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	var raw catalog.Backend
	var err error
	if e.dsn != "" {
		raw, err = pgcat.Open(context.Background(), pgcat.Options{DSN: e.dsn, Schema: "sentry_arch", AllowInsecureLocal: true})
	} else {
		raw, err = boltcat.Open(filepath.Join(e.dir, "catalog.db"))
	}
	if err != nil {
		t.Fatal(err)
	}
	b := &reviewFrameCaptureBackend{Backend: raw}
	e.st, err = store.Open(store.Options{Dir: e.dir, KeyFile: e.keyFile, Installation: inst, Catalog: b, Clock: e.now})
	if err != nil {
		t.Fatal(err)
	}
	e.ar, err = archive.New(e.st, e.cfg, e.writer, e.reader, e.kp, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.st.SetColdReader(archive.NewCold(e.st, e.reader, e.kp))
	e.ing = ingest.New(e.st, nil)
	e.ing.AddExtender(e.ar.Extend)
	return b
}

func reviewMixedFrameMembers(t *testing.T, e *env) ([]string, []string) {
	t.Helper()
	binding := store.ProducerBinding{Principal: "pr_bbbbbbbbbbbbbbbbbbbbbbbbbb", Target: "demo-web", Producer: "frame-mixed"}
	const epoch = "framemixedreview0001"
	cluster := contract.ClusterIncarnation(strings.Repeat("c", 64), "9d2643e6-2801-41b6-815c-f53dc14edde8")
	const node = "2e98199c-4708-415c-bb8f-fd7322eb5a14"
	if err := e.st.Update(func(tx *store.Tx) error {
		return tx.PutSensorSource(contract.SensorSource{Format: contract.FormatSensorSource, Target: binding.Target, Producer: binding.Producer, Cluster: cluster, NodeUID: node, Kinds: []string{contract.SensorProcessExec}, Planes: []string{contract.PlaneProcess}, CreatedAt: e.now()})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	var ordered, native []string
	for i := 0; i < 65; i++ {
		if i == 8 || i == 16 {
			ordered = append(ordered, e.commit(fmt.Sprintf("/between-frames/%d", i), []byte("exact mixed HTTP body")))
			e.advance(time.Millisecond)
		}
		at := e.now()
		r := &contract.SensorRecord{Format: contract.FormatSensorRecord, Kind: contract.SensorProcessExec, Identity: contract.EvidenceIdentity{Installation: inst, Target: binding.Target, Producer: binding.Producer, Epoch: epoch, Sequence: uint64(i + 1)}, Source: contract.SensorSourceInfo{Collector: "tetragon", CollectorVersion: "review", PolicyRevision: strings.Repeat("a", 64), NativeID: fmt.Sprint(i)}, Scope: contract.SensorScope{Cluster: cluster, NodeUID: node}, Workload: &contract.WorkloadRef{Attribution: contract.AttributionMetadata, Namespace: "review", PodUID: "28d64e45-61d4-4593-b454-95b142203ce4"}, Times: contract.SensorTimes{OccurredAt: &at, OccurredClock: contract.ClockNodeRealtime, ObservedAt: at, SealedAt: at}, Completeness: contract.Completeness{Status: contract.CompletenessComplete}, Exec: &contract.ProcessExec{Process: contract.ProcessRef{ExecID: fmt.Sprint(i), PID: uint32(i + 1), Binary: "/bin/true"}, Acquisition: contract.AcquireKernelEvent, Argv: []byte("mixed"), ArgvForm: contract.ArgvJoinedLossy}}
		got, err := e.st.CommitSensorRecords(binding, []*contract.SensorRecord{r}, []store.SensorHook{e.ar.ExtendSensor})
		if err != nil || len(got) != 1 || got[0].Err != nil {
			t.Fatal(err, got)
		}
		id := got[0].Receipt.EvidenceID
		native = append(native, id)
		ordered = append(ordered, id)
		e.advance(time.Millisecond)
	}
	return ordered, native
}

func TestReviewNativeFramesMixedPublicationEqualsCurrentAtomicReference(t *testing.T) {
	t.Setenv("SENTRY_TEST_ARCHIVE_NATIVE_FRAMES", "0")
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Second, SegmentMaxRecords: 256})
	reviewEnableGrouped(t, e)
	ordered, native := reviewMixedFrameMembers(t, e)
	pause := errors.New("pause uploaded segment before publication")
	e.ar.Faults = &archive.Faults{BeforeCommit: func() error { return pause }}
	e.advance(2 * time.Second)
	lease := e.lease("mixed-publication-review")
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	c := e.custody(native[0])
	segment := e.segment(c.SegmentID)
	if !reflect.DeepEqual(segment.Entries, ordered) {
		t.Fatal("fixture does not interleave HTTP with native frame boundaries", segment.Entries, ordered)
	}
	b := reviewFrameReopen(t, e)
	lease, err := work.Acquire(e.st, archive.LeaseName, "mixed-publication-review-after-reopen", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b.segment = segment.ID
	if err := archive.CommitNativeFrameForIndependentReview(e.ar, lease, segment.ID); !errors.Is(err, reviewFramePublicationAbort) {
		t.Fatal("reference not captured after full SQL writes", err)
	}
	before := b.captured
	e.ar.EnableNativeFramePublicationExperiment()
	if err := e.st.View(func(tx *store.Tx) error {
		seg, err := archive.GetSegment(tx, segment.ID)
		if err != nil {
			return err
		}
		n, f, err := archive.NativeFramePlanForIndependentReview(e.ar, tx, seg, e.now())
		if err != nil || n != 65 || f != 5 {
			t.Fatal("mixed case not fast eligible", n, f, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := archive.CommitNativeFrameForIndependentReview(e.ar, lease, segment.ID); !errors.Is(err, reviewFramePublicationAbort) {
		t.Fatal("candidate not captured after full SQL writes", err)
	}
	if b.captures != 2 || !reflect.DeepEqual(before, b.captured) {
		var changed []string
		for bucket, rows := range before {
			if !reflect.DeepEqual(rows, b.captured[bucket]) {
				changed = append(changed, bucket)
			}
		}
		t.Fatal("complete mixed publication differs from current atomic reference", b.captures, changed)
	}
	for _, id := range ordered {
		if c := e.custody(id); c.State != contract.ArchivePending {
			t.Fatal("capture committed publication", id, c)
		}
	}
}
