package agent

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// tetragonLossCounters are the Tetragon v1.7 counters of events lost
// between the kernel and the export, node-wide (they cannot be attributed
// to a namespace).
var tetragonLossCounters = []string{
	"tetragon_observer_ringbuf_events_lost_total",
	"tetragon_observer_ringbuf_queue_events_lost_total",
	"tetragon_missed_prog_probes_total",
	"tetragon_missed_link_probes_total",
	"tetragon_notify_overflowed_events_total",
	"tetragon_export_ratelimit_events_dropped_total",
}

// LossSample is one read of the collector's loss counters.
type LossSample struct {
	Lost uint64 // all loss counters
	// ByPlane splits Lost: a missed-probe counter names its policy, whose
	// plane it is charged to; "" holds node-wide loss (ring buffers,
	// export) and probes of unmapped policies, charged to every plane.
	ByPlane   map[string]uint64
	StartTime float64 // the collector process start time (its counter epoch)
	OK        bool
}

// basePolicy is Tetragon's own sensors (exec, exit, clone).
const basePolicy = "__base__"

// planeOfPolicy maps a loss counter's policy label to a plane.
func planeOfPolicy(labels string, policyPlanes map[string]string) string {
	_, rest, ok := strings.Cut(labels, `policy="`)
	if !ok {
		return ""
	}
	policy, _, _ := strings.Cut(rest, `"`)
	if policy == basePolicy {
		return contract.PlaneProcess
	}
	return policyPlanes[policy]
}

// readLoss scrapes the collector's Prometheus endpoint and sums the loss
// counters (all label sets).
func readLoss(ctx context.Context, url string, policyPlanes map[string]string) LossSample {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return LossSample{}
	}
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
		return LossSample{}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return LossSample{}
	}
	return parseLoss(io.LimitReader(resp.Body, 32<<20), policyPlanes)
}

func parseLoss(r io.Reader, policyPlanes map[string]string) LossSample {
	out := LossSample{OK: true, ByPlane: map[string]uint64{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		// name{labels} value [timestamp] or name value [timestamp]; label
		// values may contain spaces, so the value follows the last '}'.
		name, rest, labels := line, "", ""
		if i := strings.IndexByte(line, '{'); i >= 0 {
			j := strings.LastIndexByte(line, '}')
			if j < i {
				continue
			}
			name, rest, labels = line[:i], line[j+1:], line[i+1:j]
		} else if i := strings.IndexByte(line, ' '); i >= 0 {
			name, rest = line[:i], line[i:]
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		v, err := strconv.ParseFloat(fields[0], 64)
		if err != nil {
			continue
		}
		if name == "process_start_time_seconds" {
			out.StartTime = v
			continue
		}
		for _, c := range tetragonLossCounters {
			if name == c && v > 0 {
				out.Lost += uint64(v)
				plane := ""
				if strings.HasPrefix(name, "tetragon_missed_") {
					plane = planeOfPolicy(labels, policyPlanes)
				}
				out.ByPlane[plane] += uint64(v)
			}
		}
	}
	return out
}
