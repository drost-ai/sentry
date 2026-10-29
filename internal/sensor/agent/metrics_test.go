package agent

import (
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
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
