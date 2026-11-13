package archive_test

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

type protectionFixture struct {
	t   *testing.T
	e   *env
	b   store.ProducerBinding
	seq int
}

func newProtectionFixture(t *testing.T, records int) *protectionFixture {
	var traces []archive.SegmentTrace
	e := mixedCostEnv(t, &traces)
	nativeReviewEnable(t, e, e.ar.Config().Class)
	cfg := *e.st.GroupRetention()
	cfg.MaxProtectedRecords = records
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	return &protectionFixture{t: t, e: e, b: mixedCostRegister(t, e)[0]}
}

// admit commits n sensor records that each open their own incident.
func (f *protectionFixture) admit(n int) []string { return f.admitFor(n, 0) }

// admitFor commits n records; a non-zero workload makes them share one
// source, so they are citations of one incident.
func (f *protectionFixture) admitFor(n, workload int) []string {
	f.t.Helper()
	var records []*contract.SensorRecord
	var ids []string
	for i := 0; i < n; i++ {
		f.seq++
		r := mixedCostSensor(f.b.Target, 0, f.seq, f.e.now())
		r.Kind = contract.SensorProcessExec
		r.LogFrag, r.Exit, r.Socket, r.File, r.Heartbeat = nil, nil, nil, nil, nil
		r.Workload = &contract.WorkloadRef{Attribution: contract.AttributionMetadata, Namespace: "e05-app-a", PodName: "probe", ContainerID: "containerd://" + strings.Repeat("9", 64), ContainerName: "load"}
		r.Exec = &contract.ProcessExec{Process: contract.ProcessRef{ExecID: fmt.Sprint("probe-", f.seq), PID: 1, Binary: "/tmp/q01-probe"}, Parent: &contract.ProcessRef{ExecID: "parent", PID: 2, Binary: "/bin/sh"}, Argv: []byte("/tmp/q01-probe"), ArgvForm: contract.ArgvJoinedLossy, Acquisition: contract.AcquireKernelEvent}
		r.Workload.PodUID = fmt.Sprintf("%08d-4708-415c-bb8f-fd7322eb5a14", f.seq+100)
		if workload != 0 {
			r.Workload.PodUID = fmt.Sprintf("%08d-4708-415c-bb8f-fd7322eb5a14", workload)
		}
		if err := r.Validate(); err != nil {
			f.t.Fatal(err)
		}
		records = append(records, r)
		ids = append(ids, r.Identity.EvidenceID())
	}
	results, err := f.e.st.CommitSensorRecords(f.b, records, []store.SensorHook{f.e.ar.ExtendSensor})
	if err != nil {
		f.t.Fatal(err)
	}
	for _, r := range results {
		if r.Err != nil {
			f.t.Fatal(r.Err)
		}
	}
	return ids
}

func (f *protectionFixture) detector(horizon time.Duration) *detect.Detector {
	d := detect.New(f.e.st, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	d.SetProtectionHorizon(horizon)
	return d
}

func (f *protectionFixture) drain(d *detect.Detector) {
	f.t.Helper()
	for range 32 {
		n, err := d.ProcessAvailable()
		if errors.Is(err, work.ErrLeaseLost) {
			continue
		}
		if err != nil {
			f.t.Fatalf("detector: %T %v", err, err)
		}
		if n == 0 {
			return
		}
	}
	f.t.Fatal("detector did not drain")
}

func (f *protectionFixture) release(d *detect.Detector) int {
	f.t.Helper()
	total := 0
	for range 64 {
		n, err := d.ReleaseDueProtection()
		if errors.Is(err, work.ErrLeaseLost) {
			continue
		}
		if err != nil {
			f.t.Fatalf("release: %T %v", err, err)
		}
		total += n
		if n == 0 {
			return total
		}
	}
	f.t.Fatal("release did not settle")
	return 0
}

func (f *protectionFixture) usage() int {
	f.t.Helper()
	var u store.GroupProtectionStatus
	if err := f.e.st.View(func(tx *store.Tx) error {
		var err error
		u, _, err = tx.GroupProtectionUsage()
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return u.Records
}

// The budget must turn over: incident claims end one horizon after their
// citation, so a budget sized for the concurrent set never refuses.
func TestIncidentProtectionTurnsOverWithoutLeak(t *testing.T) {
	f := newProtectionFixture(t, 3)
	d := f.detector(time.Hour)
	for cycle := 0; cycle < 4; cycle++ {
		ids := f.admit(3)
		f.drain(d)
		if refused, _ := d.ProtectionRefusals(); refused != 0 {
			t.Fatal("a turned-over budget refused a claim in cycle", cycle, refused)
		}
		if got := f.usage(); got != 3 {
			t.Fatal("protected records before the horizon", cycle, got)
		}
		f.e.advance(59 * time.Minute)
		if n := f.release(d); n != 0 || f.usage() != 3 {
			t.Fatal("claims ended before their horizon", cycle, n, f.usage())
		}
		f.e.advance(2 * time.Minute)
		if n := f.release(d); n != 3 {
			t.Fatal("incidents released at the horizon", cycle, n)
		}
		if got := f.usage(); got != 0 {
			t.Fatal("budget not returned exactly", cycle, got)
		}
		if n := f.release(d); n != 0 {
			t.Fatal("release is not idempotent", cycle, n)
		}
		if err := f.e.st.View(func(tx *store.Tx) error {
			incidents, err := detect.List(tx, f.b.Target, 64)
			if err != nil {
				return err
			}
			stated := 0
			for _, s := range incidents {
				cur, found, err := detect.Current(tx, d, s.IncidentID)
				if err != nil || !found {
					t.Fatal("incident unreadable after release", found, err)
				}
				if slices.Contains(ids, cur.Evidence[0]) {
					if !slices.Contains(cur.Uncertainties, detect.UncertaintyProtectionEnded) {
						t.Fatal("a released incident must say its protection ended")
					}
					stated++
				}
				// The published revision is immutable and predates the release.
				rev, found, err := detect.Revision(tx, s.IncidentID, s.CurrentRevision)
				if err != nil || !found || slices.Contains(rev.Uncertainties, detect.UncertaintyProtectionEnded) {
					t.Fatal("a published revision was rewritten", found, err)
				}
			}
			if stated != 3 {
				t.Fatal("citations retained and stated", stated)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// Ending the incident's claim must leave another owner's protection and its
// share of the budget intact; the last release returns it exactly once. A
// restarted detector resumes from the catalog's due index.
func TestIncidentProtectionReleaseKeepsOtherOwners(t *testing.T) {
	f := newProtectionFixture(t, 8)
	d := f.detector(time.Hour)
	ids := f.admit(2)
	f.drain(d)
	if err := f.e.st.Update(func(tx *store.Tx) error { return tx.ProtectGroupEvidence(ids[0], "hold", "hd_overlap", true) }); err != nil {
		t.Fatal(err)
	}
	if got := f.usage(); got != 2 {
		t.Fatal("an added owner must not reserve twice", got)
	}
	f.e.advance(61 * time.Minute)
	restarted := f.detector(time.Hour) // nothing but the catalog carries over
	if n := f.release(restarted); n != 2 {
		t.Fatal("restarted detector released", n)
	}
	if got := f.usage(); got != 1 {
		t.Fatal("the held record must stay protected and reserved", got)
	}
	if err := f.e.st.Update(func(tx *store.Tx) error {
		// A second explicit owner is still accepted on the held record.
		return tx.ProtectGroupEvidence(ids[0], "preservation", "pv_overlap", true)
	}); err != nil {
		t.Fatal(err)
	}
	for _, owner := range [][2]string{{"hold", "hd_overlap"}, {"preservation", "pv_overlap"}, {"hold", "hd_overlap"}} {
		if err := f.e.st.Update(func(tx *store.Tx) error { return tx.ReleaseProtectedEvidence(ids[0], owner[0], owner[1]) }); err != nil {
			t.Fatal("release", owner, err)
		}
	}
	if got := f.usage(); got != 0 {
		t.Fatal("the last owner must return the reservation exactly once", got)
	}
}

// Without a horizon nothing is released: the earlier behaviour is the default
// for a detector that was not given one.
func TestIncidentProtectionWithoutHorizonIsKept(t *testing.T) {
	f := newProtectionFixture(t, 4)
	d := f.detector(0)
	f.admit(2)
	f.drain(d)
	f.e.advance(48 * time.Hour)
	if n := f.release(d); n != 0 || f.usage() != 2 {
		t.Fatal("claims ended without a horizon", n, f.usage())
	}
}

// A claim ends one horizon after its own citation. A later citation of the
// same incident must not extend it, or the horizon would not bound claim age
// and rate x horizon would not size the budget.
func TestIncidentProtectionHorizonIsPerClaim(t *testing.T) {
	f := newProtectionFixture(t, 8)
	d := f.detector(time.Hour)
	first := f.admitFor(1, 7)
	f.drain(d)
	f.e.advance(2 * time.Minute) // within the incident's idle window
	second := f.admitFor(1, 7)
	f.drain(d)
	var incident string
	if err := f.e.st.View(func(tx *store.Tx) error {
		incidents, err := detect.List(tx, f.b.Target, 8)
		if err != nil {
			return err
		}
		if len(incidents) != 1 {
			t.Fatal("fixture must cite both records from one incident", len(incidents))
		}
		incident = incidents[0].IncidentID
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := f.usage(); got != 2 {
		t.Fatal("both citations protected", got)
	}
	f.e.advance(59 * time.Minute) // 61 minutes after the first, 59 after the second
	if n := f.release(d); n != 1 || f.usage() != 1 {
		t.Fatal("only the first claim reached its horizon", n, f.usage())
	}
	if err := f.e.st.View(func(tx *store.Tx) error {
		cur, found, err := detect.Current(tx, d, incident)
		if err != nil || !found || !slices.Equal(cur.Evidence, []string{first[0], second[0]}) {
			t.Fatal("citations must be kept", found, err, cur.Evidence)
		}
		if !slices.Contains(cur.Uncertainties, detect.UncertaintyProtectionEnded) {
			t.Fatal("the incident's current state must say so at the release commit")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.e.advance(2 * time.Minute)
	if n := f.release(d); n != 1 || f.usage() != 0 {
		t.Fatal("the second claim ends at its own horizon", n, f.usage())
	}
}

// One release transaction ends a bounded number of claims and the next call
// resumes, so a large due set cannot hold the writer in one transaction.
func TestIncidentProtectionSweepIsBoundedAndResumes(t *testing.T) {
	f := newProtectionFixture(t, 80)
	d := f.detector(time.Hour)
	f.admit(70)
	f.drain(d)
	if got := f.usage(); got != 70 {
		t.Fatal("fixture claims", got)
	}
	// Three further owners on every cited record: the release must leave them.
	if err := f.e.st.Update(func(tx *store.Tx) error {
		incidents, err := detect.List(tx, f.b.Target, 128)
		if err != nil {
			return err
		}
		for _, in := range incidents {
			cur, _, err := detect.Current(tx, d, in.IncidentID)
			if err != nil {
				return err
			}
			for _, owner := range []string{"a", "b", "c"} {
				if err := tx.ProtectGroupEvidence(cur.Evidence[0], "action", owner, false); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.e.advance(61 * time.Minute)
	var steps []int
	for range 8 {
		began := time.Now()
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
		// Reported, not asserted: wall time of one bounded step on this
		// machine, including the lease renewal and commit.
		t.Logf("release step ended %d claims in %s on %s", n, time.Since(began).Round(time.Microsecond), f.e.st.Catalog().Kind)
		steps = append(steps, n)
	}
	if !slices.Equal(steps, []int{64, 6}) || f.usage() != 70 {
		t.Fatal("bounded resumable sweep that leaves the other owners' protection", steps, f.usage())
	}
}

// A process that stops between two release steps loses nothing and repeats
// nothing: the next process resumes from the catalog alone.
func TestIncidentProtectionSweepSurvivesRestart(t *testing.T) {
	f := newProtectionFixture(t, 80)
	d := f.detector(time.Hour)
	f.admit(70)
	f.drain(d)
	f.e.advance(61 * time.Minute)
	first := 0
	for range 8 {
		n, err := d.ReleaseDueProtection()
		if errors.Is(err, work.ErrLeaseLost) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		first = n
		break
	}
	if first != 64 || f.usage() != 6 {
		t.Fatal("first bounded step", first, f.usage())
	}
	f.e.reopen()
	d = f.detector(time.Hour)
	if got := f.release(d); got != 6 || f.usage() != 0 {
		t.Fatal("the restarted sweep must end exactly the remaining claims", got, f.usage())
	}
	if got := f.release(d); got != 0 {
		t.Fatal("a finished sweep released again", got)
	}
	// Every incident states the release once, and the budget is reusable.
	if err := f.e.st.View(func(tx *store.Tx) error {
		incidents, err := detect.List(tx, f.b.Target, 128)
		if err != nil {
			return err
		}
		if len(incidents) != 70 {
			t.Fatal("incidents after restart", len(incidents))
		}
		for _, in := range incidents {
			cur, _, err := detect.Current(tx, d, in.IncidentID)
			if err != nil {
				return err
			}
			n := 0
			for _, u := range cur.Uncertainties {
				if u == detect.UncertaintyProtectionEnded {
					n++
				}
			}
			if n != 1 {
				t.Fatal("release statement count", in.IncidentID, n)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.admit(70)
	f.drain(d)
	if refused, _ := d.ProtectionRefusals(); f.usage() != 70 || refused != 0 {
		t.Fatal("the released budget must be reusable after restart", f.usage(), refused)
	}
}

// Claims written before expiry was configured get a transition grace period
// measured from one durable activation instant. Restarts and repeated
// indexing must not move it, and nothing is released at activation.
func TestIncidentProtectionLegacyClaimsGetOneDurableGracePeriod(t *testing.T) {
	f := newProtectionFixture(t, 200)
	legacy := f.detector(0) // the behaviour before the setting existed
	f.admit(130)
	f.drain(legacy)
	f.e.advance(72 * time.Hour) // long past any horizon measured from citation
	backfill := func(d *detect.Detector) int {
		t.Helper()
		steps := 0
		for range 16 {
			done, err := d.BackfillProtection()
			if errors.Is(err, work.ErrLeaseLost) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			steps++
			if done {
				return steps
			}
		}
		t.Fatal("backfill did not finish")
		return 0
	}
	d := f.detector(time.Hour)
	if steps := backfill(d); steps < 3 {
		t.Fatal("130 incidents must take several bounded steps", steps)
	}
	if n := f.release(d); n != 0 || f.usage() != 130 {
		t.Fatal("activation itself released legacy claims", n, f.usage())
	}
	f.e.advance(59 * time.Minute)
	restarted := f.detector(time.Hour)
	if steps := backfill(restarted); steps != 1 {
		t.Fatal("a completed backfill must be a no-op", steps)
	}
	if n := f.release(restarted); n != 0 || f.usage() != 130 {
		t.Fatal("legacy claims ended inside their grace period", n, f.usage())
	}
	f.e.advance(2 * time.Minute)
	if n := f.release(restarted); n != 130 || f.usage() != 0 {
		t.Fatal("legacy claims must end one horizon after activation, unmoved by the restart", n, f.usage())
	}
}

// An incident that stays active fills its 64 citations, its claims expire,
// and it then receives more evidence. Citations, protection and what the
// incident says about them must stay truthful, and the release must be
// visible in the journal at its own commit.
func TestIncidentProtectionFullActiveIncidentStaysTruthful(t *testing.T) {
	f := newProtectionFixture(t, 80)
	d := f.detector(time.Hour)
	f.admitFor(70, 9)
	f.drain(d)
	var incident string
	check := func(stage string, citations, count int, ended bool) {
		t.Helper()
		if err := f.e.st.View(func(tx *store.Tx) error {
			incidents, err := detect.List(tx, f.b.Target, 8)
			if err != nil || len(incidents) != 1 {
				t.Fatal(stage, "one continuing incident", len(incidents), err)
			}
			incident = incidents[0].IncidentID
			cur, found, err := detect.Current(tx, d, incident)
			if err != nil || !found || len(cur.Evidence) != citations || cur.EvidenceCount != count {
				t.Fatal(stage, "citations", found, err, len(cur.Evidence), cur.EvidenceCount)
			}
			if slices.Contains(cur.Uncertainties, detect.UncertaintyProtectionEnded) != ended {
				t.Fatal(stage, "statement about ended protection must match the facts")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	check("filled", 64, 70, false)
	if got := f.usage(); got != 64 {
		t.Fatal("one claim per citation, none for uncited evidence", got)
	}
	for range 2 { // activity every 20 minutes keeps the incident open
		f.e.advance(20 * time.Minute)
		f.admitFor(1, 9)
		f.drain(d)
	}
	check("still active", 64, 72, false)
	f.e.advance(21 * time.Minute)
	head := f.e.st.JournalHead()
	if n := f.release(d); n != 64 || f.usage() != 0 {
		t.Fatal("every claim ends at its own horizon despite continued activity", n, f.usage())
	}
	check("released", 64, 72, true)
	events, _, _, _, err := f.e.st.ReadEvents(head, 256, 1<<20, func(e *contract.Event) bool { return e.Type == contract.EventIncidentRevised })
	if err != nil {
		t.Fatal(err)
	}
	visible := false
	for _, ev := range events {
		if ev.Subject.ID == incident && strings.Contains(string(ev.Data), `"protection":"released"`) {
			visible = true
		}
	}
	if !visible {
		t.Fatal("the release commit must publish a journal event for the incident")
	}
	f.e.advance(time.Minute)
	f.admitFor(1, 9)
	f.drain(d)
	check("evidence after release", 64, 73, true)
	if got := f.usage(); got != 0 {
		t.Fatal("uncited later evidence must not be protected, and nothing is resurrected", got)
	}
}

// Closing an incident ends only that incident's claims, at once and without
// a horizon: another owner of the same record keeps it protected, and the
// due index no longer names the closed incident.
func TestIncidentCloseReleasesOnlyItsOwnClaims(t *testing.T) {
	f := newProtectionFixture(t, 8)
	d := f.detector(time.Hour)
	ids := f.admit(2)
	f.drain(d)
	if err := f.e.st.Update(func(tx *store.Tx) error { return tx.ProtectGroupEvidence(ids[0], "hold", "hd_close", true) }); err != nil {
		t.Fatal(err)
	}
	closed := 0
	if err := f.e.st.Update(func(tx *store.Tx) error {
		closed = 0
		incidents, err := detect.List(tx, f.b.Target, 8)
		if err != nil {
			return err
		}
		for _, s := range incidents {
			cur, _, err := detect.Current(tx, d, s.IncidentID)
			if err != nil {
				return err
			}
			done, target, err := d.Close(tx, s.IncidentID, "pr_test", cur.Revision, cur.EnvelopeRevision)
			if err != nil || target != f.b.Target {
				return fmt.Errorf("close %s: %v %v", s.IncidentID, target, err)
			}
			if done {
				closed++
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if closed != 2 || f.usage() != 1 {
		t.Fatal("close must release its own claims and keep the held record", closed, f.usage())
	}
	f.e.advance(2 * time.Hour)
	if n := f.release(d); n != 0 {
		t.Fatal("the horizon sweep found claims of closed incidents", n)
	}
	if err := f.e.st.Update(func(tx *store.Tx) error { return tx.ReleaseProtectedEvidence(ids[0], "hold", "hd_close") }); err != nil {
		t.Fatal(err)
	}
	if got := f.usage(); got != 0 {
		t.Fatal("the hold's release must return the last reservation", got)
	}
	if err := f.e.st.View(func(tx *store.Tx) error {
		incidents, err := detect.List(tx, f.b.Target, 8)
		if err != nil {
			return err
		}
		for _, s := range incidents {
			cur, found, err := detect.Current(tx, d, s.IncidentID)
			if err != nil || !found || len(cur.Evidence) != 1 || !slices.Contains(cur.Uncertainties, detect.UncertaintyProtectionEnded) {
				t.Fatal("a closed incident keeps its citation and says protection ended", found, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
