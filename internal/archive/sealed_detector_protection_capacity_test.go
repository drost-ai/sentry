package archive_test

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"testing"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// A full protected-evidence budget once stopped every detector commit
// (aged run e10-aged-reserve-0588e65-a: 2,755 consecutive failed batches,
// checkpoint pinned, journal floor held). The detector must keep recording
// and escalating; the incident states that its citation is unprotected,
// existing protection is untouched and explicit owners are still refused.
func TestDetectorContinuesWhenProtectionBudgetIsFull(t *testing.T) {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	cfg := *e.st.GroupRetention()
	cfg.MaxProtectedRecords = 2
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	b := mixedCostRegister(t, e)[0]
	var records []*contract.SensorRecord
	var ids []string
	for seq := 1; seq <= 5; seq++ {
		r := mixedCostSensor(b.Target, 0, seq, e.now())
		r.Kind = contract.SensorProcessExec
		r.LogFrag = nil
		r.Exec = &contract.ProcessExec{Process: contract.ProcessRef{ExecID: fmt.Sprint("probe-", seq), PID: 1, Binary: "/tmp/q01-probe"}, Parent: &contract.ProcessRef{ExecID: "parent", PID: 2, Binary: "/bin/sh"}, Argv: []byte("/tmp/q01-probe"), ArgvForm: contract.ArgvJoinedLossy, Acquisition: contract.AcquireKernelEvent}
		r.Workload.PodUID = fmt.Sprintf("%08d-4708-415c-bb8f-fd7322eb5a14", seq+100)
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		records = append(records, r)
		ids = append(ids, r.Identity.EvidenceID())
	}
	results, err := e.st.CommitSensorRecords(b, records, []store.SensorHook{e.ar.ExtendSensor})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
	}
	detector := detect.New(e.st, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	var escalations int
	detector.OnEscalation = func(contract.EscalationEventData) { escalations++ }
	for range 16 {
		n, err := detector.ProcessAvailable()
		if errors.Is(err, work.ErrLeaseLost) {
			continue
		}
		if err != nil {
			t.Fatalf("a full protection budget stopped the detector: %T %v", err, err)
		}
		if n == 0 {
			break
		}
	}
	if lag := detector.Lag(); lag != 0 {
		t.Fatal("detector checkpoint did not pass the budget refusal; lag", lag)
	}
	if refused, at := detector.ProtectionRefusals(); refused != 3 || at.IsZero() {
		t.Fatal("refused citations not counted exactly", refused, at)
	}
	if escalations != 5 {
		t.Fatal("every incident must still escalate", escalations)
	}
	protected, flagged := 0, 0
	if err := e.st.View(func(tx *store.Tx) error {
		usage, ok, err := tx.GroupProtectionUsage()
		if err != nil || !ok || usage.Records != 2 || usage.MaxRecords != 2 {
			t.Fatal("budget must hold exactly the accepted claims", usage, ok, err)
		}
		g, err := tx.EvidenceGroupFor(ids[0])
		if err != nil {
			return err
		}
		if g.Exceptions != 2 {
			t.Fatal("existing protection changed", g.Exceptions)
		}
		incidents, err := detect.List(tx, b.Target, 16)
		if err != nil {
			return err
		}
		if len(incidents) != 5 {
			t.Fatal("incidents recorded", len(incidents))
		}
		for _, s := range incidents {
			rev, found, err := detect.Revision(tx, s.IncidentID, s.CurrentRevision)
			if err != nil || !found || len(rev.Evidence) != 1 || !slices.Contains(ids, rev.Evidence[0]) {
				t.Fatal("incident revision", found, err, rev.Evidence)
			}
			if slices.Contains(rev.Uncertainties, detect.UncertaintyEvidenceUnprotected) {
				flagged++
			} else {
				protected++
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if protected != 2 || flagged != 3 {
		t.Fatal("an incident must say exactly when its citation is unprotected", protected, flagged)
	}
	// An explicit owner is still refused, never silently unprotected.
	err = e.st.Update(func(tx *store.Tx) error { return tx.ProtectGroupEvidence(ids[4], "hold", "hd_capacity_probe", true) })
	if !store.IsProtectionCapacity(err) {
		t.Fatal("explicit protection must still be refused at capacity", err)
	}
}
