package store

import (
	"sync"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
)

// KS-19 Q-01 writer diagnostics: with them on, a transaction is recorded
// under its caller's class with its mutex wait, hold, callback, flush and
// commit, reads and writes; grouped calls add their queue waits, their
// own callback time and their rollbacks, and the group's transaction is
// recorded under the group class. Off, nothing is recorded.
func TestWriterDiagnostics(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	writerdiag.Reset()
	if err := s.Update(func(tx *Tx) error { return tx.PutRaw(bucketMeta, "diag-off", []byte("x")) }); err != nil {
		t.Fatal(err)
	}
	if snap := writerdiag.Take(); len(snap.Phases) != 0 {
		t.Fatalf("recorded while off: %+v", snap.Phases)
	}
	writerdiag.Enable(true)
	defer writerdiag.Enable(false)
	if err := s.Update(func(tx *Tx) error {
		tx.GetRaw(bucketMeta, "diag-off")
		return tx.PutRaw(bucketMeta, "diag-on", []byte("value"))
	}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s.UpdateGrouped(func(tx *Tx) error {
				if i == 0 {
					tx.PutRaw(bucketMeta, "rolled-back", []byte("x"))
					return errTestRollback
				}
				return tx.PutRaw(bucketMeta, "grouped", []byte{byte(i)})
			})
		}(i)
	}
	wg.Wait()
	snap := writerdiag.Take()
	phases := map[[2]string]writerdiag.Phase{}
	for _, p := range snap.Phases {
		phases[[2]string{p.Class, p.Phase}] = p
	}
	counters := map[[2]string]uint64{}
	for _, c := range snap.Counters {
		counters[[2]string{c.Class, c.Counter}] = c.Value
	}
	want := []string{writerdiag.PhaseMutexWait, writerdiag.PhaseHeld, writerdiag.PhaseCallback, writerdiag.PhaseFlush, writerdiag.PhaseCommit}
	if e.postgres() {
		want = append(want, writerdiag.PhaseBegin, writerdiag.PhaseOwner)
	}
	for _, class := range []string{writerdiag.ClassOther, writerdiag.ClassGroup} {
		for _, ph := range want {
			if phases[[2]string{class, ph}].N == 0 {
				t.Errorf("no %s %s: %+v", class, ph, snap.Phases)
			}
		}
	}
	for _, ph := range []string{writerdiag.PhaseQueueArrival, writerdiag.PhaseQueueWriter, writerdiag.PhaseCallback, writerdiag.PhaseRollback} {
		if phases[[2]string{writerdiag.ClassOther, ph}].N == 0 {
			t.Errorf("grouped calls recorded no %s", ph)
		}
	}
	if counters[[2]string{writerdiag.ClassOther, writerdiag.CountGroupCalls}] != 8 || counters[[2]string{writerdiag.ClassOther, writerdiag.CountRollbacks}] != 1 {
		t.Errorf("group counters %+v", snap.Counters)
	}
	if counters[[2]string{writerdiag.ClassOther, writerdiag.CountWrites}] == 0 || counters[[2]string{writerdiag.ClassOther, writerdiag.CountWriteBytes}] == 0 {
		t.Errorf("write counters %+v", snap.Counters)
	}
	if e.postgres() && counters[[2]string{writerdiag.ClassOther, writerdiag.CountReads}] == 0 {
		t.Errorf("read counters %+v", snap.Counters)
	}
}

var errTestRollback = errorString("rolled back")

type errorString string

func (e errorString) Error() string { return string(e) }
