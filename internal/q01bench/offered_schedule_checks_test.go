package q01bench

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func perfectSchedule() []ledgerLine {
	start := t0.UnixNano()
	rows := []ledgerLine{{K: "schedule", O: start, N: 765, S: 100}}
	seq := [producers]uint64{}
	for tick := uint64(0); tick < 20; tick++ {
		for p := range producers {
			base := sensorBaseQuota(765, p, tick)
			n := base
			if tick == 0 {
				n++
			}
			rows = append(rows, ledgerLine{K: "seal", P: p, Q: seq[p] + 1, Due: start + int64(tick+1)*int64(batchInterval), O: start + int64(tick+1)*int64(batchInterval) + int64(time.Millisecond), Base: base, N: n})
			seq[p] += uint64(n)
		}
	}
	for n := 1; n <= 500; n++ {
		due := start + int64(n)*int64(10*time.Millisecond)
		rows = append(rows, ledgerLine{K: "h", Due: due, T: due + int64(2*time.Millisecond)})
	}
	return rows
}
func TestOfferedScheduleRejectsUnderfeedQuotasDuplicatesAndLateDispatch(t *testing.T) {
	w := window{Start: t0.Add(time.Second), End: t0.Add(4 * time.Second)}
	l := load{SensorPerSecond: 765, HTTPPerSecond: 100}
	rows := perfectSchedule()
	out, err := checkOfferedSchedule(rows, l, w, nil)
	if err != nil || !out.Complete || out.ExpectedBase != 2295 || out.ExpectedHTTP != 300 {
		t.Fatal(out, err)
	}
	for _, alter := range []func([]ledgerLine) []ledgerLine{
		func(rows []ledgerLine) []ledgerLine { return append(rows[:13:13], rows[14:]...) },
		func(rows []ledgerLine) []ledgerLine { rows[13].Base--; return rows },
		func(rows []ledgerLine) []ledgerLine { return append(rows, rows[13]) },
		func(rows []ledgerLine) []ledgerLine {
			for i := range rows {
				if rows[i].K == "h" {
					rows[i].T = rows[i].Due + int64(2*time.Second)
					break
				}
			}
			return rows
		},
	} {
		if out, err := checkOfferedSchedule(alter(perfectSchedule()), l, w, nil); err == nil || out.Complete {
			t.Fatal("invalid workload was accepted", out, err)
		}
	}
}
func TestOperatorLateSuccessIsARecordedFailure(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "operator.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	op := &operatorRun{ledger: f}
	op.record(operatorEntry{Due: t0, Started: t0.Add(time.Millisecond), Finished: t0.Add(2*time.Second + time.Nanosecond)})
	if op.err() == nil || op.entries[0].Error == "" {
		t.Fatal("late successful response was silently accepted")
	}
}
