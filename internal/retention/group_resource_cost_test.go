package retention_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

type resourcePhaseCost struct {
	Reads, Keys, Commits   uint64
	Native                 store.NativeGroupStatistics
	WriterNanos, WallNanos int64
}

func measureResourcePhase(t *testing.T, st *store.Store, fn func() error) resourcePhaseCost {
	t.Helper()
	r, w, c, g, held := st.BackendReads(), st.BackendWrites(), st.Commits(), st.NativeGroupStatistics(), st.WriterTime()
	start := time.Now()
	if err := fn(); err != nil {
		t.Fatal(err)
	}
	a := st.NativeGroupStatistics()
	return resourcePhaseCost{st.BackendReads() - r, st.BackendWrites() - w, st.Commits() - c, store.NativeGroupStatistics{Reads: a.Reads - g.Reads, Writes: a.Writes - g.Writes, Drops: a.Drops - g.Drops, PhysicalNanos: a.PhysicalNanos - g.PhysicalNanos}, int64(st.WriterTime() - held), int64(time.Since(start))}
}

func costSensors(t *testing.T, e *env, n int) (store.ProducerBinding, string, []string) {
	t.Helper()
	b := store.ProducerBinding{Principal: e.binding.Principal, Target: e.binding.Target, Producer: "cost-sensor"}
	const epoch = "resourcecostepoch01"
	cluster := contract.ClusterIncarnation(strings.Repeat("c", 64), "9d2643e6-2801-41b6-815c-f53dc14edde8")
	const node = "2e98199c-4708-415c-bb8f-fd7322eb5a14"
	if err := e.st.Update(func(tx *store.Tx) error {
		return tx.PutSensorSource(contract.SensorSource{Format: contract.FormatSensorSource, Target: b.Target, Producer: b.Producer, Cluster: cluster, NodeUID: node, Kinds: []string{contract.SensorProcessExec}, Planes: []string{contract.PlaneProcess}, CreatedAt: e.now()})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.RegisterEpoch(b, epoch); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for offset := 0; offset < n; offset += 64 {
		var records []*contract.SensorRecord
		for i := offset; i < min(n, offset+64); i++ {
			at := e.now()
			r := &contract.SensorRecord{Format: contract.FormatSensorRecord, Kind: contract.SensorProcessExec, Identity: contract.EvidenceIdentity{Installation: inst, Target: b.Target, Producer: b.Producer, Epoch: epoch, Sequence: uint64(i + 1)}, Source: contract.SensorSourceInfo{Collector: "tetragon", CollectorVersion: "cost", PolicyRevision: strings.Repeat("a", 64), NativeID: fmt.Sprint(i)}, Scope: contract.SensorScope{Cluster: cluster, NodeUID: node}, Workload: &contract.WorkloadRef{Attribution: contract.AttributionMetadata, Namespace: "e05-app-a", PodUID: "28d64e45-61d4-4593-b454-95b142203ce4"}, Times: contract.SensorTimes{OccurredAt: &at, OccurredClock: contract.ClockNodeRealtime, ObservedAt: at, SealedAt: at}, Completeness: contract.Completeness{Status: contract.CompletenessComplete}, Exec: &contract.ProcessExec{Process: contract.ProcessRef{ExecID: fmt.Sprintf("cost-%d", i), PID: uint32(i + 1), Binary: "/bin/true"}, Acquisition: contract.AcquireKernelEvent, Argv: []byte("cost-input"), ArgvForm: contract.ArgvJoinedLossy}}
			if err := r.Validate(); err != nil {
				t.Fatal(err)
			}
			records = append(records, r)
			ids = append(ids, r.Identity.EvidenceID())
		}
		got, err := e.st.CommitSensorRecords(b, records, []store.SensorHook{e.ar.ExtendSensor})
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range got {
			if v.Err != nil {
				t.Fatal(v.Err)
			}
		}
	}
	return b, epoch, ids
}

// Unlike the primitive gate, this includes real archive bytes, one raw-protected
// exception, replacement proof, the actual resource deletion handler and native
// physical drops. Ordinary member count grows tenfold; resources/owners do not.
// CPU, metadata and physical bytes/time are reported, not asserted constant.
func TestNativeArchiveResourceLifecycleCostGate(t *testing.T) {
	if os.Getenv("SENTRY_E08_RESOURCE_COST_GATE") != "1" {
		t.Skip("explicit archive resource lifecycle cost gate")
	}
	type result struct {
		Members                                                                                                                                  int
		Admission, Archive, LegacyRetirement, Preparation, Replacement, Retirement, NativePhysical, RemotePhysical, HistoryPreparation, Metadata resourcePhaseCost
		ObjectBytes, MemberMetadataBytes                                                                                                         int
	}
	var results []result
	for _, n := range []int{100, 1000} {
		e := newEnv(t)
		e.journal = store.JournalLimits{RetainSeconds: 600}
		e.reopen()
		cfg := store.GroupRetention{BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20, ArchiveMaxRecords: 4096}
		if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
			t.Fatal(err)
		}
		// The fixture owns services directly; mirror the platform's durable
		// resource enqueue hook rather than starting unrelated workers.
		e.st.AddGroupRawRetired(func(tx *store.Tx, g *store.EvidenceGroup) error {
			for id := range g.Segments {
				if err := work.Enqueue(tx, retention.Queue, work.LaneBulk, "s:"+id, e.now(), nil); err != nil {
					return err
				}
			}
			return nil
		})
		e.apply(e.spec(time.Minute, time.Minute))
		var b store.ProducerBinding
		var epoch string
		var ids []string
		var legacy string
		r := result{Members: n}
		r.Admission = measureResourcePhase(t, e.st, func() error {
			b, epoch, ids = costSensors(t, e, n)
			legacy = e.commitInline("/fixed-legacy", []byte("one fixed HTTP member"))
			return nil
		})
		var gid string
		if err := e.st.Update(func(tx *store.Tx) error {
			g, err := tx.EvidenceGroupFor(ids[0])
			if err != nil {
				return err
			}
			if g == nil || g.Count != uint64(n) {
				return fmt.Errorf("wrong group membership: %+v", g)
			}
			gid = g.ID
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.ret.PlaceHold(e.custody, contract.HoldRequest{Target: e.binding.Target, EvidenceIDs: []string{ids[0]}, Reason: "cost gate fixed raw owner", IdempotencyKey: "resource-cost-hold"}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.Settle(b, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: epoch, SettledThrough: uint64(n), RestoreIncarnation: e.st.Incarnation(), IdempotencyKey: "resource-cost-settle"}); err != nil {
			t.Fatal(err)
		}
		r.Archive = measureResourcePhase(t, e.st, func() error { e.archiveAll(); return nil })
		original := e.segmentOf(ids[0])
		if original == nil || len(original.Entries) != n+1 || original.NativeMembers != uint64(n) || len(original.LegacyMembers) != 1 || original.LegacyMembers[0] != legacy {
			t.Fatal("resource count changed", original)
		}
		for range 2 {
			if err := e.st.Update(func(tx *store.Tx) error { return tx.SealEvidenceGroup(gid) }); err != nil {
				t.Fatal(err)
			}
		}
		e.advance(65 * time.Second)
		lease, err := work.Acquire(e.st, retention.LeaseName, "cost-retention", 24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		r.LegacyRetirement = measureResourcePhase(t, e.st, func() error {
			var it *work.Item
			if err := e.st.View(func(tx *store.Tx) error {
				var err error
				it, err = work.Get(tx, retention.Queue, "t:"+e.binding.Target)
				return err
			}); err != nil {
				return err
			}
			if it == nil {
				return fmt.Errorf("target policy work missing")
			}
			return e.ret.Handle(ctx, lease, *it)
		})
		r.Preparation = measureResourcePhase(t, e.st, func() error {
			return e.st.Update(func(tx *store.Tx) error {
				out, err := tx.RetireEvidenceGroup(gid, lease.Check)
				if err == nil && (out.Raw != 0 || out.Deferred != "protected_archive_copy") {
					return fmt.Errorf("copy proof not awaited: %+v", out)
				}
				return err
			})
		})
		r.Replacement = measureResourcePhase(t, e.st, func() error { e.archiveAll(); return nil })
		copy := e.segmentOf(ids[0])
		if copy == nil || copy.ID == original.ID || len(copy.Entries) != 1 {
			t.Fatal("exception not isolated", copy)
		}
		r.ObjectBytes = int(original.Size + copy.Size)
		v, _ := json.Marshal(original)
		r.MemberMetadataBytes = len(v)
		r.Retirement = measureResourcePhase(t, e.st, func() error {
			return e.st.Update(func(tx *store.Tx) error {
				out, err := tx.RetireEvidenceGroup(gid, lease.Check)
				if err == nil && (out.Raw != uint64(n) || out.Derived != uint64(n)) {
					return fmt.Errorf("retirement incomplete: %+v", out)
				}
				return err
			})
		})
		r.NativePhysical = measureResourcePhase(t, e.st, func() error {
			if err := e.st.CollectEvidenceGroup(ctx, gid, true, lease.Check); err != nil {
				return err
			}
			return e.st.CollectEvidenceGroup(ctx, gid, false, lease.Check)
		})
		var item *work.Item
		if err := e.st.View(func(tx *store.Tx) error {
			var err error
			item, err = work.Get(tx, retention.Queue, "s:"+original.ID)
			return err
		}); err != nil || item == nil {
			t.Fatal("resource was not durably queued", item, err)
		}
		r.RemotePhysical = measureResourcePhase(t, e.st, func() error { return e.ret.Handle(ctx, lease, *item) })
		if _, err := e.reader.Head(ctx, original.ObjectKey, original.VersionID); !errors.Is(err, objstore.ErrNotFound) {
			t.Fatal("ordinary object was not deleted", err)
		}
		if _, err := e.reader.Head(ctx, copy.ObjectKey, copy.VersionID); err != nil {
			t.Fatal("protected version lost", err)
		}
		// Journal closure and its post-publication anchor are separate commits.
		// Establish them before advancing the history clock; otherwise a late
		// first maintenance pass only starts the journal's horizon.
		e.advance(11 * time.Second)
		r.HistoryPreparation = measureResourcePhase(t, e.st, func() error {
			// Existing legacy accounting must finish its bounded startup
			// phases before grouped publication anchors can be finalized.
			for range 8 {
				resourceStep(t, e)
				ready := true
				if err := e.st.View(func(tx *store.Tx) error {
					return tx.ForEach("journal_groups", "", "", func(_ string, raw []byte) error {
						var g struct {
							Closed   bool       `json:"closed"`
							SealedAt *time.Time `json:"sealed_at"`
						}
						if err := json.Unmarshal(raw, &g); err != nil {
							return err
						}
						ready = ready && g.Closed && g.SealedAt != nil
						return nil
					})
				}); err != nil {
					return err
				}
				if ready {
					return nil
				}
			}
			return fmt.Errorf("journal publication anchors did not settle")
		})
		e.advance(11 * time.Minute)
		r.Metadata = measureResourcePhase(t, e.st, func() error {
			for range 6 {
				resourceStep(t, e)
			}
			return nil
		})
		if err := e.st.View(func(tx *store.Tx) error {
			header, err := archive.GetSegment(tx, original.ID)
			if err != nil {
				return err
			}
			if header != nil {
				return fmt.Errorf("expired ordinary resource metadata retained: %+v", header)
			}
			problems, err := archive.ValidateIndexes(tx, 16)
			if len(problems) > 0 {
				return fmt.Errorf("archive index problems: %+v", problems)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if r.Metadata.Native.Drops == 0 {
			_ = e.st.View(func(tx *store.Tx) error {
				h, f := tx.Head()
				t.Log("history diagnostic", e.now(), h, f)
				return tx.ForEach("journal_groups", "", "", func(k string, v []byte) error { t.Log(k, string(v)); return nil })
			})
			t.Fatal("history phase did not physically collect any journal unit", r.Metadata)
		}
		if err := e.st.EvictLocal(ids[0], func(*store.Tx) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if raw, source, err := e.st.EnvelopeBytes(ids[0]); err != nil || len(raw) == 0 || source != "archive" {
			t.Fatal("protected cold read failed", source, err)
		}
		if r.NativePhysical.Native.Drops != 2 {
			t.Fatal("physical native effects omitted", r.NativePhysical)
		}
		results = append(results, r)
	}
	for _, stage := range []struct {
		name string
		pick func(result) resourcePhaseCost
	}{
		{"fixed legacy member", func(r result) resourcePhaseCost { return r.LegacyRetirement }},
		{"preparation", func(r result) resourcePhaseCost { return r.Preparation }},
		{"replacement", func(r result) resourcePhaseCost { return r.Replacement }},
		{"retirement", func(r result) resourcePhaseCost { return r.Retirement }},
		{"native physical", func(r result) resourcePhaseCost { return r.NativePhysical }},
		{"remote physical", func(r result) resourcePhaseCost { return r.RemotePhysical }},
		{"resource and journal history", func(r result) resourcePhaseCost { return r.Metadata }},
		{"journal publication anchor", func(r result) resourcePhaseCost { return r.HistoryPreparation }},
	} {
		a, b := stage.pick(results[0]), stage.pick(results[1])
		if a.Reads != b.Reads || a.Keys != b.Keys || a.Commits != b.Commits || a.Native.Reads != b.Native.Reads || a.Native.Writes != b.Native.Writes {
			t.Fatalf("%s serialized work grew with ordinary members: %+v / %+v", stage.name, a, b)
		}
	}
	for _, r := range results {
		v, _ := json.Marshal(r)
		t.Log(string(v))
	}
}
