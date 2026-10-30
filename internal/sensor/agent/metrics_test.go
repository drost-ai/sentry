package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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

// Found live (KS-15 collector restart): after Tetragon restarted on a
// node it could not associate many events with their pods, and its
// export's namespace filter dropped them without any loss counter. Its
// event cache's pod_info failures are stated as enrichment_failed gaps of
// unknown extent, at most every 30 s; the first sample and a restart
// start new baselines.
func TestUnassociatedEventsAreStated(t *testing.T) {
	a := &Agent{cfg: &Config{Tetragon: &TetragonConfig{}}, stats: map[string]*planeStats{}, sourceState: map[string]string{}, sourceWhy: map[string]string{}}
	for _, p := range contract.SensorPlanes {
		a.stats[p] = &planeStats{}
	}
	sample := func(start float64, exec, exit, kprobe int) LossSample {
		m := fmt.Sprintf(`tetragon_event_cache_fetch_failures_total{entry_type="pod_info",event_type="PROCESS_EXEC"} %d
tetragon_event_cache_fetch_failures_total{entry_type="pod_info",event_type="PROCESS_EXIT"} %d
tetragon_event_cache_fetch_failures_total{entry_type="pod_info",event_type="PROCESS_KPROBE"} %d
tetragon_event_cache_fetch_failures_total{entry_type="parent_info",event_type="PROCESS_EXIT"} 99
process_start_time_seconds %g
`, exec, exit, kprobe, start)
		return parseLoss(strings.NewReader(m), nil)
	}
	t0 := time.Date(2026, 10, 29, 22, 3, 0, 0, time.UTC)
	if n := a.observeCollector(sample(1, 500, 500, 100), t0); len(n) != 0 {
		t.Fatalf("the first sample's totals were stated: %+v", n)
	}
	if n := a.observeCollector(sample(1, 510, 530, 100), t0.Add(10*time.Second)); len(n) != 0 {
		t.Fatalf("stated before the interval: %+v", n)
	}
	notes := a.observeCollector(sample(1, 520, 540, 160), t0.Add(30*time.Second))
	got := map[string]string{}
	for _, g := range notes {
		if g.reason != contract.GapEnrichmentFailed || g.known || !g.first.Equal(t0) {
			t.Fatalf("note %+v", g)
		}
		got[g.plane] = g.detail
	}
	if !strings.Contains(got[contract.PlaneProcess], " 60 events") || !strings.Contains(got[contract.PlaneFile], " 60 events") || !strings.Contains(got[contract.PlaneFlow], " 60 events") {
		t.Fatalf("unassociated counts %v", got)
	}
	if n := a.observeCollector(sample(1, 520, 540, 160), t0.Add(70*time.Second)); len(n) != 0 {
		t.Fatalf("no new failures, yet %+v", n)
	}
	// A restarted collector: a restart gap, and its counters a new baseline.
	notes = a.observeCollector(sample(2, 5, 5, 5), t0.Add(80*time.Second))
	if len(notes) != 3 || notes[0].reason != contract.GapCollectorRestart {
		t.Fatalf("restart %+v", notes)
	}
	if n := a.observeCollector(sample(2, 5, 5, 5), t0.Add(120*time.Second)); len(n) != 0 {
		t.Fatalf("the restarted collector's totals were stated: %+v", n)
	}
}

// A collector that restarted while no agent watched it (killed while the
// agents were replaced, or a node reboot) is a restart gap all the same:
// the collector the previous agent last saw is a spool cursor, committed
// with the heartbeats. Its span runs from when that collector was last
// seen to when the new one started.
func TestCollectorRestartAcrossAgentRestarts(t *testing.T) {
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
	agent := func() *Agent {
		a := &Agent{cfg: &Config{Tetragon: &TetragonConfig{}}, sp: sp, stats: map[string]*planeStats{}, sourceState: map[string]string{}, sourceWhy: map[string]string{}}
		for _, p := range contract.SensorPlanes {
			a.stats[p] = &planeStats{}
		}
		return a
	}
	sample := func(start time.Time) LossSample {
		return parseLoss(strings.NewReader(fmt.Sprintf("process_start_time_seconds %.6f\n", float64(start.UnixMicro())/1e6)), nil)
	}
	persist := func(a *Agent) {
		t.Helper()
		if _, err := sp.Commit(nil, map[string][]byte{collectorCursor: a.collectorCursorValue()}); err != nil {
			t.Fatal(err)
		}
	}
	t0 := time.Date(2026, 10, 30, 21, 30, 0, 0, time.UTC)
	first := t0.Add(-7 * time.Hour)
	a := agent()
	if a.collectorCursorValue() != nil {
		t.Fatal("a cursor before any sample")
	}
	a.observeCollector(sample(first), t0)
	a.observeCollector(sample(first), t0.Add(5*time.Second))
	persist(a)
	// The agent is replaced; the collector kept running: no gap.
	b := agent()
	if n := b.observeCollector(sample(first), t0.Add(30*time.Second)); len(n) != 0 {
		t.Fatalf("a running collector stated as restarted: %+v", n)
	}
	persist(b)
	// The agent is replaced again and the collector restarted meanwhile.
	restarted := t0.Add(62 * time.Second)
	c := agent()
	notes := c.observeCollector(sample(restarted), t0.Add(90*time.Second))
	if len(notes) != 3 {
		t.Fatalf("restart while no agent watched: %+v", notes)
	}
	for _, g := range notes {
		if g.reason != contract.GapCollectorRestart || g.known || !g.first.Equal(t0.Add(30*time.Second)) || !g.last.Equal(restarted) {
			t.Fatalf("note %+v", g)
		}
	}
	if n := c.observeCollector(sample(restarted), t0.Add(95*time.Second)); len(n) != 0 {
		t.Fatalf("stated twice: %+v", n)
	}
	// A restart the agent watches spans its last sample to the new start.
	again := t0.Add(150 * time.Second)
	notes = c.observeCollector(sample(again), t0.Add(160*time.Second))
	if len(notes) != 3 || !notes[0].first.Equal(t0.Add(95*time.Second)) || !notes[0].last.Equal(again) {
		t.Fatalf("watched restart %+v", notes)
	}
	persist(c)
	// A start time that is not one is no collector identity.
	if s := parseLoss(strings.NewReader("process_start_time_seconds NaN\n"), nil); s.StartTime != 0 {
		t.Fatalf("NaN start time kept: %v", s.StartTime)
	}
	var mark collectorMark
	if err := json.Unmarshal(sp.Cursor(collectorCursor), &mark); err != nil || !mark.SeenAt.Equal(t0.Add(160*time.Second)) || time.Unix(0, int64(mark.StartTime*1e9)).Sub(again).Abs() > time.Millisecond {
		t.Fatalf("cursor %+v %v", mark, err)
	}
}

// Found live (KS-19): a degradation lasts as long as its cause. One
// unanswered metrics scrape (the collector restarting) left every kernel
// plane degraded until the agent restarted; a full spool did the same once
// it had room again. Each now ends with its cause, and a plane degraded
// for another reason keeps it.
func TestDegradationEndsWithItsCause(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "spool.key")
	if _, err := seal.GenerateKeyFile(key, "sensor-spool"); err != nil {
		t.Fatal(err)
	}
	sp, err := spool.Open(spool.Options{Dir: filepath.Join(dir, "spool"), KeyFile: key, Installation: "inst", Producers: map[string]string{"demo": "sn-a"}, MaxBytes: 16 << 10})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	tg := &target{cfg: TargetConfig{Target: "demo"}, producer: "sn-a", planes: map[string]bool{contract.PlaneProcess: true, contract.PlaneFile: true, contract.PlaneFlow: true}}
	a := &Agent{cfg: &Config{Installation: "inst", Tetragon: &TetragonConfig{}}, sp: sp, log: slog.New(slog.NewTextHandler(testWriter{t}, nil)), clock: time.Now,
		cluster: "kc_" + strings.Repeat("ab", 16), nodeUID: nodeUID, nodeName: "e05-conv-worker", targets: []*target{tg}, policyRev: strings.Repeat("c", 64),
		counterEpoch: "epoch00000000001", stats: map[string]*planeStats{}, sourceState: map[string]string{}, sourceWhy: map[string]string{}}
	for _, p := range contract.SensorPlanes {
		a.stats[p] = &planeStats{}
		a.sourceState[p] = contract.SourceAvailable
	}
	state := func(p string) string {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.sourceState[p] + ": " + a.sourceWhy[p]
	}
	ok := parseLoss(strings.NewReader("process_start_time_seconds 1761752500\n"), nil)
	a.observeCollector(ok, time.Now())
	a.observeCollector(LossSample{}, time.Now())
	if st := state(contract.PlaneFile); st != contract.SourceDegraded+": "+whyMetricsUnreachable {
		t.Fatalf("metrics unreachable: %s", st)
	}
	a.mu.Lock()
	a.sourceWhy[contract.PlaneFlow] = "another reason"
	a.mu.Unlock()
	a.observeCollector(ok, time.Now())
	if st := state(contract.PlaneFile); st != contract.SourceAvailable+": " {
		t.Fatalf("metrics answered again, yet %s", st)
	}
	if st := state(contract.PlaneFlow); st != contract.SourceDegraded+": another reason" {
		t.Fatalf("a degradation of another cause was cleared: %s", st)
	}
	a.mu.Lock()
	a.sourceState[contract.PlaneFlow], a.sourceWhy[contract.PlaneFlow] = contract.SourceAvailable, ""
	a.mu.Unlock()

	// Fill the spool, then commit once more: the planes are paused until
	// delivered records make room, and available again after.
	for {
		if _, err := sp.Commit([]*contract.SensorRecord{a.heartbeat(tg, time.Now())}, nil); errors.Is(err, spool.ErrFull) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() {
		done <- a.commit(context.Background(), []*contract.SensorRecord{a.heartbeat(tg, time.Now())}, spool.Changes{})
	}()
	deadline := time.Now().Add(5 * time.Second)
	for state(contract.PlaneProcess) != contract.SourceDegraded+": "+whySpoolFull {
		if time.Now().After(deadline) {
			t.Fatalf("spool full: %s", state(contract.PlaneProcess))
		}
		time.Sleep(10 * time.Millisecond)
	}
	pending, err := sp.PendingWindow("demo", 1000, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var seqs []uint64
	for _, p := range pending {
		seqs = append(seqs, p.Seq)
	}
	if err := sp.MarkDelivered("demo", seqs); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow} {
		if st := state(p); st != contract.SourceAvailable+": " {
			t.Fatalf("the spool has room again, yet %s is %s", p, st)
		}
	}
}
