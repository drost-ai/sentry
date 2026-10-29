package agent

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/sensor/spool"
)

// Real Tetragon v1.7.1 counters from e05-conv after tcp_set_state was
// added to the net policy: its kprobe_multi missed 8 runs. The loss is the
// flow plane's; ring-buffer and export loss stays every plane's.
const tetragonMetrics = `# HELP tetragon_missed_prog_probes_total The total number of Tetragon probe missed by program.
# TYPE tetragon_missed_prog_probes_total counter
tetragon_missed_prog_probes_total{attach="2 retkprobes",policy="e05-file-observe"} 0
tetragon_missed_prog_probes_total{attach="kprobe_multi (4 functions)",policy="e05-net-observe"} 8
tetragon_missed_prog_probes_total{attach="sched/sched_process_exec",policy="__base__"} 1
tetragon_missed_prog_probes_total{attach="other",policy="someone-elses-policy"} 2
tetragon_observer_ringbuf_events_lost_total 3
tetragon_export_ratelimit_events_dropped_total 0
process_start_time_seconds 1.7617525e+09
`

func TestLossIsChargedToItsPolicysPlane(t *testing.T) {
	s := parseLoss(strings.NewReader(tetragonMetrics), map[string]string{"e05-net-observe": contract.PlaneFlow, "e05-file-observe": contract.PlaneFile})
	if !s.OK || s.Lost != 14 || s.StartTime == 0 {
		t.Fatalf("sample %+v", s)
	}
	want := map[string]uint64{contract.PlaneFlow: 8, contract.PlaneProcess: 1, "": 5}
	for k, v := range want {
		if s.ByPlane[k] != v {
			t.Fatalf("by plane %v, want %v", s.ByPlane, want)
		}
	}
	if s.ByPlane[contract.PlaneFile] != 0 {
		t.Fatalf("file plane charged: %v", s.ByPlane)
	}
}

// Real Tetragon v1.7.1 policy metrics from e05-conv-worker2 while
// e05-net-observe was disabled with tetra (KS-15 source-disable case).
const policyMetrics = `tetragon_tracingpolicy_kernel_memory_bytes{policy="e05-file-observe",policy_namespace=""} 3.79876e+06
tetragon_tracingpolicy_kernel_memory_bytes{policy="e05-net-observe",policy_namespace=""} %s
tetragon_tracingpolicy_loaded{state="disabled"} %s
tetragon_tracingpolicy_loaded{state="enabled"} 1
tetragon_tracingpolicy_loaded{state="error"} 0
tetragon_tracingpolicy_loaded{state="load_error"} %s
process_start_time_seconds 1.7617525e+09
`

func TestUnloadedPolicyIsStatedOnItsPlane(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "spool.key")
	if _, err := seal.GenerateKeyFile(key, "sensor-spool"); err != nil {
		t.Fatal(err)
	}
	sp, err := spool.Open(spool.Options{Dir: filepath.Join(dir, "spool"), KeyFile: key, Installation: "inst", Producers: map[string]string{"demo": "sns-a"}, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	a := &Agent{cfg: &Config{Tetragon: &TetragonConfig{PolicyPlanes: map[string]string{"e05-net-observe": contract.PlaneFlow, "e05-file-observe": contract.PlaneFile}}},
		sp: sp, counterEpoch: "epoch00000000001", stats: map[string]*planeStats{}, sourceState: map[string]string{}, sourceWhy: map[string]string{}}
	tg := &target{cfg: TargetConfig{Target: "demo"}, producer: "sns-a", planes: map[string]bool{contract.PlaneProcess: true, contract.PlaneFile: true, contract.PlaneFlow: true}}
	for _, p := range contract.SensorPlanes {
		a.stats[p] = &planeStats{}
		a.sourceState[p] = contract.SourceAvailable
	}
	sample := func(netMem, disabled, loadErr string) LossSample {
		return parseLoss(strings.NewReader(fmt.Sprintf(policyMetrics, netMem, disabled, loadErr)), a.cfg.Tetragon.PolicyPlanes)
	}
	states := func() map[string]contract.PlaneStatus {
		out := map[string]contract.PlaneStatus{}
		for _, p := range a.heartbeat(tg, time.Now()).Heartbeat.Planes {
			out[p.Plane] = p
		}
		return out
	}
	t0 := time.Date(2026, 10, 29, 21, 40, 0, 0, time.UTC)
	if notes := a.checkPolicies(sample("3.793928e+06", "0", "0"), t0); len(notes) != 0 || states()[contract.PlaneFlow].State != contract.SourceAvailable {
		t.Fatalf("both loaded: %+v", notes)
	}
	notes := a.checkPolicies(sample("0", "1", "0"), t0.Add(10*time.Second))
	st := states()
	if len(notes) != 1 || notes[0].plane != contract.PlaneFlow || notes[0].reason != contract.GapSourceDisabled || notes[0].known {
		t.Fatalf("disabled: %+v", notes)
	}
	if st[contract.PlaneFlow].State != contract.SourceDisabled || !strings.Contains(st[contract.PlaneFlow].Reason, "e05-net-observe") || st[contract.PlaneFile].State != contract.SourceAvailable {
		t.Fatalf("plane states while disabled: %+v", st)
	}
	if notes := a.checkPolicies(sample("0", "1", "0"), t0.Add(20*time.Second)); len(notes) != 0 {
		t.Fatalf("a continuing outage is not a new gap: %+v", notes)
	}
	notes = a.checkPolicies(sample("3.793928e+06", "0", "0"), t0.Add(100*time.Second))
	if len(notes) != 1 || !notes[0].first.Equal(t0.Add(10*time.Second)) || !notes[0].last.Equal(t0.Add(100*time.Second)) || states()[contract.PlaneFlow].State != contract.SourceAvailable {
		t.Fatalf("re-enabled: %+v", notes)
	}
	// Deleted, with a policy failing to load: unavailable, not disabled.
	deleted := strings.Replace(fmt.Sprintf(policyMetrics, "1", "0", "1"), `tetragon_tracingpolicy_kernel_memory_bytes{policy="e05-net-observe",policy_namespace=""} 1`+"\n", "", 1)
	notes = a.checkPolicies(parseLoss(strings.NewReader(deleted), a.cfg.Tetragon.PolicyPlanes), t0.Add(200*time.Second))
	if len(notes) != 1 || notes[0].reason != contract.GapSourceUnavailable || states()[contract.PlaneFlow].State != contract.SourceUnavailable {
		t.Fatalf("deleted: %+v %+v", notes, states()[contract.PlaneFlow])
	}
	// A collector without the per-policy metric changes nothing.
	if notes := a.checkPolicies(parseLoss(strings.NewReader(tetragonMetrics), a.cfg.Tetragon.PolicyPlanes), t0.Add(300*time.Second)); len(notes) != 0 {
		t.Fatalf("no policy metric: %+v", notes)
	}
}
