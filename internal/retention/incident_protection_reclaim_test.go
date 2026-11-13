package retention_test

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// A falling budget counter is not reclamation. After the detector ends an
// incident's claims at their horizon, the cited records (already copied out
// of their retired, collected group) must actually be retired by the ordinary
// workers, and no remaining incident index may keep them.
func TestReleasedIncidentCitationsAreActuallyRetired(t *testing.T) {
	e := newEnv(t)
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 256, MaxRecords: 100000, MaxSources: 8, MaxProtectedRecords: 16, MaxProtectedBytes: 16 << 20, CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	e.apply(e.spec(time.Minute, time.Minute))
	b, epoch, _ := costSensors(t, e, 0) // registers the source and epoch only
	cluster := contract.ClusterIncarnation(strings.Repeat("c", 64), "9d2643e6-2801-41b6-815c-f53dc14edde8")
	var records []*contract.SensorRecord
	var ids []string
	for i := 1; i <= 2; i++ {
		at := e.now()
		// An execution from a temporary directory under a shell: a rule fires
		// and each pod is its own incident.
		r := &contract.SensorRecord{Format: contract.FormatSensorRecord, Kind: contract.SensorProcessExec, Identity: contract.EvidenceIdentity{Installation: inst, Target: b.Target, Producer: b.Producer, Epoch: epoch, Sequence: uint64(i)}, Source: contract.SensorSourceInfo{Collector: "tetragon", CollectorVersion: "cost", PolicyRevision: strings.Repeat("a", 64), NativeID: fmt.Sprint(i)}, Scope: contract.SensorScope{Cluster: cluster, NodeUID: "2e98199c-4708-415c-bb8f-fd7322eb5a14"}, Workload: &contract.WorkloadRef{Attribution: contract.AttributionMetadata, Namespace: "e05-app-a", PodUID: fmt.Sprintf("%08d-61d4-4593-b454-95b142203ce4", i)}, Times: contract.SensorTimes{OccurredAt: &at, OccurredClock: contract.ClockNodeRealtime, ObservedAt: at, SealedAt: at}, Completeness: contract.Completeness{Status: contract.CompletenessComplete}, Exec: &contract.ProcessExec{Process: contract.ProcessRef{ExecID: fmt.Sprint("probe-", i), PID: 1, Binary: "/tmp/q01-probe"}, Parent: &contract.ProcessRef{ExecID: "parent", PID: 2, Binary: "/bin/sh"}, Argv: []byte("/tmp/q01-probe"), ArgvForm: contract.ArgvJoinedLossy, Acquisition: contract.AcquireKernelEvent}}
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		records = append(records, r)
		ids = append(ids, r.Identity.EvidenceID())
	}
	if got, err := e.st.CommitSensorRecords(b, records, []store.SensorHook{e.ar.ExtendSensor}); err != nil {
		t.Fatal(err)
	} else {
		for _, v := range got {
			if v.Err != nil {
				t.Fatal(v.Err)
			}
		}
	}
	const horizon = 30 * time.Minute
	detector := func() *detect.Detector {
		d := detect.New(e.st, slog.New(slog.NewJSONHandler(io.Discard, nil)))
		d.SetProtectionHorizon(horizon)
		return d
	}
	drain := func(d *detect.Detector) {
		t.Helper()
		for range 32 {
			n, err := d.ProcessAvailable()
			if errors.Is(err, work.ErrLeaseLost) {
				continue
			}
			if err != nil {
				t.Fatalf("detector: %T %v", err, err)
			}
			if n == 0 {
				return
			}
		}
		t.Fatal("detector did not drain")
	}
	usage := func() int {
		t.Helper()
		var u store.GroupProtectionStatus
		if err := e.st.View(func(tx *store.Tx) error { var err error; u, _, err = tx.GroupProtectionUsage(); return err }); err != nil {
			t.Fatal(err)
		}
		return u.Records
	}
	d := detector()
	drain(d)
	var cited []string
	var group string
	if err := e.st.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err != nil {
			return err
		}
		group = g.ID
		incidents, err := detect.List(tx, b.Target, 8)
		if err != nil {
			return err
		}
		for _, s := range incidents {
			cur, _, err := detect.Current(tx, d, s.IncidentID)
			if err != nil {
				return err
			}
			cited = append(cited, cur.Evidence...)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(cited) == 0 || usage() != len(cited) {
		t.Fatal("fixture must produce real incident citations with claims", len(cited), usage())
	}
	e.archiveAll()
	lease, err := work.Acquire(e.st, archive.LeaseName, "archiver-test", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		if err := e.ar.Step(ctx, lease); err != nil {
			t.Fatal(err)
		}
	}
	drain(d)
	e.advance(65 * time.Second)
	retired := false
	for range 7 {
		if err := e.st.Update(func(tx *store.Tx) error {
			out, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
			retired = err == nil && out.Raw == 2
			return err
		}); err != nil {
			t.Fatal(err)
		}
		drain(d)
		if retired {
			break
		}
	}
	if !retired {
		t.Fatal("raw group did not retire")
	}
	e.run()
	if _, err := e.st.Settle(b, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: epoch, SettledThrough: 2, RestoreIncarnation: e.st.Incarnation(), IdempotencyKey: "incident-reclaim-settle"}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		_, err := tx.RetireEvidenceGroup(group, func(*store.Tx) error { return nil })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []bool{true, false} {
		if err := e.st.CollectEvidenceGroup(ctx, group, raw, func(*store.Tx) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	e.reopen() // restart: only the catalog carries the lifecycle
	m := metadataService(t, e, 60)
	d = detector()
	cycle := func() {
		t.Helper()
		e.advance(2 * time.Minute)
		drain(d)
		e.run()
		metadataSteps(t, m, 8)
	}
	cycle()
	for _, id := range cited {
		if _, found, err := e.st.SensorObservation(id); err != nil || !found {
			t.Fatal("a cited projection was lost while its claim was live", id, found, err)
		}
	}
	if n, err := d.ReleaseDueProtection(); err != nil || n != 0 {
		t.Fatal("claims ended before their horizon", n, err)
	}
	e.advance(horizon)
	released := 0
	for range 8 {
		n, err := d.ReleaseDueProtection()
		if errors.Is(err, work.ErrLeaseLost) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
		released += n
	}
	if released != len(cited) || usage() != 0 {
		t.Fatal("claims released at the horizon", released, len(cited), usage())
	}
	cycle()
	cycle()
	for _, id := range cited {
		if _, found, err := e.st.SensorObservation(id); err != nil || found {
			t.Fatal("a released citation was not retired", id, found, err)
		}
		if err := e.st.View(func(tx *store.Tx) error {
			c, err := archive.GetCustody(tx, id)
			if err != nil {
				return err
			}
			if c != nil {
				t.Fatal("a released citation kept its custody row", id)
			}
			// What a reader who follows the citation is told: the public
			// observation route answers evidence_expired exactly when this
			// tombstone says the derived data expired, never "not found".
			tomb, err := tx.RecordTombstone(id)
			if err != nil {
				return err
			}
			if tomb == nil || tomb.DerivedExpiredAt == nil || tomb.Target != b.Target {
				t.Fatalf("a retired citation must read as expired, not unknown: %+v", tomb)
			}
			held, err := tx.GroupNeedsMetadata(id)
			if err == nil && held {
				t.Fatal("a released citation is still pinned by a protection reference", id)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// The incident itself remains readable and says what happened.
	if err := e.st.View(func(tx *store.Tx) error {
		incidents, err := detect.List(tx, b.Target, 8)
		if err != nil || len(incidents) == 0 {
			t.Fatal("incident lost", len(incidents), err)
		}
		for _, s := range incidents {
			cur, found, err := detect.Current(tx, d, s.IncidentID)
			if err != nil || !found || len(cur.Evidence) == 0 {
				t.Fatal("incident unreadable after its citations were retired", found, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
