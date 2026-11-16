package q01bench

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

type offeredScheduleResult struct {
	Start        time.Time `json:"planned_start"`
	End          time.Time `json:"planned_end"`
	ExpectedBase int       `json:"expected_base_sensor"`
	Base         int       `json:"scheduled_base_sensor"`
	ExpectedHTTP int       `json:"expected_http"`
	HTTP         int       `json:"scheduled_http"`
	ActualBase   int       `json:"actual_time_base_sensor"`
	ActualHTTP   int       `json:"actual_time_http"`
	BoundaryBase int       `json:"sensor_base_boundary_spill"`
	BoundaryHTTP int       `json:"http_boundary_spill"`
	MaxLagNS     int64     `json:"max_schedule_lag_ns"`
	Complete     bool      `json:"complete"`
}

// The reference single-generator fixture proves both the prescribed schedule
// AND actual offers. Exact due slots, quotas and elapsed dispatch are retained;
// matching a reduced population alone cannot establish offered-load fidelity.
// A restart/multi-ledger profile needs a separate explicit schedule adapter.
// late, when given, decides whether an offer made at actual for a slot due
// at due missed its budget; nil allows offerLagAllowance.
func assessOfferedSchedule(paths []string, l load, w window, late func(due, actual int64) bool) (offeredScheduleResult, error) {
	out := offeredScheduleResult{Start: w.Start, End: w.End}
	if len(paths) != 1 {
		return out, fmt.Errorf("reference offered schedule needs exactly one continuous generator ledger")
	}
	f, err := os.Open(paths[0])
	if err != nil {
		return out, err
	}
	defer f.Close()
	var rows []ledgerLine
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		var row ledgerLine
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			return out, err
		}
		rows = append(rows, row)
	}
	if err := sc.Err(); err != nil {
		return out, err
	}
	return checkOfferedSchedule(rows, l, w, late)
}
func checkOfferedSchedule(rows []ledgerLine, l load, w window, late func(due, actual int64) bool) (out offeredScheduleResult, err error) {
	if late == nil {
		late = func(due, actual int64) bool { return actual-due > int64(offerLagAllowance) }
	}
	out.Start, out.End = w.Start, w.End
	fail := func(s string) (offeredScheduleResult, error) { return out, fmt.Errorf("offered-load proof: %s", s) }
	var anchor int64
	headers := 0
	for _, r := range rows {
		if r.K == "schedule" {
			headers++
			anchor = r.O
			if r.N != l.SensorPerSecond || r.S != l.HTTPPerSecond {
				return fail("schedule rates differ from the declared workload")
			}
		}
	}
	if headers != 1 || anchor <= 0 || !w.End.After(w.Start) {
		return fail("missing/ambiguous schedule or invalid window")
	}
	sensors := map[[2]int64]ledgerLine{}
	http := map[int64]ledgerLine{}
	inWindow := func(n int64) bool { return n >= w.Start.UnixNano() && n < w.End.UnixNano() }
	for _, r := range rows {
		switch r.K {
		case "seal":
			if r.Due == 0 {
				if inWindow(r.O) {
					return fail("unscheduled sensor record inside measured interval")
				}
				continue
			}
			delta := r.Due - anchor
			if r.P < 0 || r.P >= producers || delta <= 0 || delta%int64(batchInterval) != 0 {
				return fail("invalid sensor due lattice")
			}
			tick := uint64(delta/int64(batchInterval) - 1)
			expected := sensorBaseQuota(l.SensorPerSecond, r.P, tick)
			extras := 0
			if r.Probe != 0 {
				extras++
				if r.Probe != r.Q+uint64(expected) {
					return fail("probe replaced base sensor offer")
				}
			}
			if tick%uint64(10*time.Second/batchInterval) == 0 {
				extras++
			}
			if r.Base != expected || r.N != r.Base+extras || r.E != "" {
				return fail("base quota, diagnostic extras or capture result differs")
			}
			key := [2]int64{int64(r.P), r.Due}
			if _, ok := sensors[key]; ok {
				return fail("duplicate sensor due slot")
			}
			sensors[key] = r
			lag := r.O - r.Due
			if lag < 0 || late(r.Due, r.O) {
				return fail("sensor actual offer missed its scheduled budget")
			}
			out.MaxLagNS = max(out.MaxLagNS, lag)
			if inWindow(r.Due) {
				out.Base += r.Base
				if !inWindow(r.O) {
					out.BoundaryBase += r.Base
				}
			}
			if inWindow(r.O) {
				out.ActualBase += r.Base
			}
		case "h":
			if r.Due == 0 {
				if inWindow(r.T) {
					return fail("unscheduled HTTP offer inside measured interval")
				}
				continue
			}
			// Reference HTTP rate100 divides one second exactly. Other rates require
			// their declared rational lattice rather than a rounded duration guess.
			if l.HTTPPerSecond <= 0 || int64(time.Second)%int64(l.HTTPPerSecond) != 0 {
				return fail("unsupported HTTP schedule rate")
			}
			interval := int64(time.Second) / int64(l.HTTPPerSecond)
			if delta := r.Due - anchor; delta <= 0 || delta%interval != 0 {
				return fail("invalid HTTP due lattice")
			}
			if _, ok := http[r.Due]; ok {
				return fail("duplicate HTTP due slot")
			}
			http[r.Due] = r
			lag := r.T - r.Due
			if lag < 0 || late(r.Due, r.T) {
				return fail("HTTP actual dispatch missed its scheduled budget")
			}
			out.MaxLagNS = max(out.MaxLagNS, lag)
			if inWindow(r.Due) {
				out.HTTP++
				if !inWindow(r.T) {
					out.BoundaryHTTP++
				}
			}
			if inWindow(r.T) {
				out.ActualHTTP++
			}
		}
	}
	if l.SensorPerSecond > 0 {
		n := max(int64(1), (w.Start.UnixNano()-anchor+int64(batchInterval)-1)/int64(batchInterval))
		for due := anchor + n*int64(batchInterval); due < w.End.UnixNano(); due += int64(batchInterval) {
			for p := range producers {
				expected := sensorBaseQuota(l.SensorPerSecond, p, uint64(n-1))
				out.ExpectedBase += expected
				if expected > 0 {
					if _, ok := sensors[[2]int64{int64(p), due}]; !ok {
						return fail("missing prescribed sensor due slot")
					}
				}
			}
			n++
		}
	}
	if l.HTTPPerSecond > 0 {
		interval := int64(time.Second) / int64(l.HTTPPerSecond)
		n := max(int64(1), (w.Start.UnixNano()-anchor+interval-1)/interval)
		for due := anchor + n*interval; due < w.End.UnixNano(); due += interval {
			out.ExpectedHTTP++
			if _, ok := http[due]; !ok {
				return fail("missing prescribed HTTP due slot")
			}
		}
	}
	if out.Base != out.ExpectedBase || out.HTTP != out.ExpectedHTTP {
		return fail("offered schedule counts do not match prescribed input")
	}
	// At most one lattice quantum on each boundary may move actual timestamps
	// across the boundary. Large scheduling debt cannot hide in average rates.
	sensorBoundary := int((int64(l.SensorPerSecond)*int64(batchInterval) + int64(time.Second) - 1) / int64(time.Second))
	if absInt(out.ActualBase-out.ExpectedBase) > sensorBoundary || absInt(out.ActualHTTP-out.ExpectedHTTP) > 1 {
		return fail("actual offered population underfeeds or overruns beyond one boundary quantum")
	}
	out.Complete = true
	return out, nil
}
func absInt(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
