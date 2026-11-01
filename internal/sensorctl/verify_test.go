package sensorctl

import (
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// A plane's verification window (KS-19 second review): it starts with
// the first covered reading, restarts on any loss, degradation, rollout
// step or agent restart, and holds only after its full length with a
// heartbeat and a probe stated inside it.
func TestPlaneWindow(t *testing.T) {
	p := &Profile{}
	t0 := time.Date(2026, 10, 31, 20, 0, 0, 0, time.UTC)
	at := func(s int) *time.Time { v := t0.Add(time.Duration(s) * time.Second); return &v }
	reading := func(s int) contract.PlaneCoverage {
		return contract.PlaneCoverage{Plane: contract.PlaneProcess, State: contract.CoverageVerified, LastHeartbeatAt: at(s), ProbeVerifiedAt: at(s), History: []contract.CoverageInterval{{From: t0, State: contract.CoverageVerified}}}
	}
	const window = 60 * time.Second
	run := func(steps func(w *planeWatch, observe func(s int, pc contract.PlaneCoverage, restarted bool))) (*planeWatch, func(s int, pc contract.PlaneCoverage) (bool, string)) {
		w := &planeWatch{first: reading(0)}
		observe := func(s int, pc contract.PlaneCoverage, restarted bool) {
			why, _ := covered(p, pc, t0)
			w.observe(t0.Add(time.Duration(s)*time.Second), pc, why, restarted)
		}
		steps(w, observe)
		return w, func(s int, pc contract.PlaneCoverage) (bool, string) {
			return w.state(p, pc, t0.Add(time.Duration(s)*time.Second), window, false)
		}
	}

	// Quiet: held after 60 s with evidence inside the window.
	_, state := run(func(w *planeWatch, observe func(int, contract.PlaneCoverage, bool)) {
		for s := 0; s <= 63; s += 3 {
			observe(s, reading(s), false)
		}
	})
	if held, msg := state(63, reading(63)); !held || !strings.Contains(msg, "stable 1m3s") {
		t.Fatalf("quiet plane: %v %s", held, msg)
	}
	if held, _ := state(30, reading(30)); held {
		t.Fatal("held before its window")
	}
	// Full length, but no heartbeat or probe stated inside the window.
	_, state = run(func(w *planeWatch, observe func(int, contract.PlaneCoverage, bool)) {
		for s := 0; s <= 63; s += 3 {
			observe(s, reading(0), false)
		}
	})
	if held, msg := state(63, reading(0)); held || !strings.Contains(msg, "waiting for a heartbeat or probe") {
		t.Fatalf("stale evidence: %v %s", held, msg)
	}

	for name, tc := range map[string]struct {
		change    func(pc *contract.PlaneCoverage)
		restarted bool
		cause     string
	}{
		"gap":            {change: func(pc *contract.PlaneCoverage) { pc.Gaps = 1 }, cause: "loss (1 gap records)"},
		"lost events":    {change: func(pc *contract.PlaneCoverage) { pc.LostKnown = 4 }, cause: "loss (4 events)"},
		"uncertain loss": {change: func(pc *contract.PlaneCoverage) { pc.LossUncertain = true }, cause: "loss of unknown extent"},
		"degradation between readings": {change: func(pc *contract.PlaneCoverage) {
			pc.History = append(pc.History, contract.CoverageInterval{From: t0.Add(31 * time.Second), State: contract.CoverageDegraded, Reason: "spool full"},
				contract.CoverageInterval{From: t0.Add(32 * time.Second), State: contract.CoverageVerified})
		}, cause: "degradation (degraded: spool full)"},
		"agent restart": {restarted: true, cause: "a rollout step or an agent restart"},
	} {
		w, state := run(func(w *planeWatch, observe func(int, contract.PlaneCoverage, bool)) {
			for s := 0; s <= 30; s += 3 {
				observe(s, reading(s), false)
			}
			pc := reading(33)
			if tc.change != nil {
				tc.change(&pc)
			}
			observe(33, pc, tc.restarted)
			for s := 36; s <= 63; s += 3 {
				next := reading(s)
				if tc.change != nil {
					tc.change(&next)
				}
				observe(s, next, false)
			}
		})
		last := reading(63)
		if tc.change != nil {
			tc.change(&last)
		}
		held, msg := state(63, last)
		if held || w.resets != 1 || !w.start.Equal(t0.Add(33*time.Second)) || !strings.Contains(msg, "last by "+tc.cause) {
			t.Fatalf("%s: held %v, resets %d, start %v: %s", name, held, w.resets, w.start, msg)
		}
		// The change stays stated; the new window holds after its length.
		for s := 66; s <= 96; s += 3 {
			next := reading(s)
			if tc.change != nil {
				tc.change(&next)
			}
			why, _ := covered(p, next, t0)
			w.observe(t0.Add(time.Duration(s)*time.Second), next, why, false)
			last = next
		}
		if held, msg := state(96, last); !held || w.resets != 1 {
			t.Fatalf("%s: a full window after the change: %v %s", name, held, msg)
		}
	}

	// Not covered: no window runs; covered again, a new one starts then.
	w, state := run(func(w *planeWatch, observe func(int, contract.PlaneCoverage, bool)) {
		observe(0, reading(0), false)
		degraded := reading(3)
		degraded.State, degraded.Reason = contract.CoverageDegraded, "events were lost in the last heartbeat interval"
		observe(3, degraded, false)
		observe(6, reading(6), false)
	})
	if held, msg := state(6, reading(6)); held || w.resets != 1 || !w.start.Equal(t0.Add(6*time.Second)) || !strings.Contains(msg, "degraded: events were lost") {
		t.Fatalf("after degradation: %v %d %v %s", held, w.resets, w.start, msg)
	}
	if why, degraded := covered(p, func() contract.PlaneCoverage {
		r := reading(3)
		r.State, r.Reason = contract.CoverageDegraded, "events were lost in the last heartbeat interval"
		return r
	}(), t0); why == "" || !degraded {
		t.Fatal("a degraded, reporting plane is not partial")
	}
	if why, degraded := covered(p, reading(3), t0.Add(time.Hour)); why == "" || degraded {
		t.Fatal("evidence from before the change counted")
	}
	// A snapshot never holds.
	if held, msg := w.state(p, reading(6), t0.Add(time.Hour), window, true); held || !strings.Contains(msg, "snapshot") {
		t.Fatalf("snapshot: %v %s", held, msg)
	}
}
