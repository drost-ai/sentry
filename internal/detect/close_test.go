package detect

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// closeObservation commits a shell execution for pod observed at at: the
// same pod is the same source, so it joins that source's open incident.
func closeObservation(tx *store.Tx, i int, pod string, at time.Time) error {
	id := batchID(i)
	obs := contract.SensorObservation{EvidenceID: id, Target: "demo-web", Kind: contract.SensorProcessExec, Times: contract.SensorTimes{OccurredAt: &at, ObservedAt: at, SealedAt: at}, Workload: &contract.WorkloadRef{PodUID: pod, Namespace: "app", Attribution: contract.AttributionMetadata}, Process: &contract.ProcessSummary{ExecID: fmt.Sprintf("exec-%d", i), Binary: "/bin/sh", BinaryName: "sh", Acquisition: contract.AcquireKernelEvent}}
	obs.Durability.Archive = contract.ArchiveCommitted
	if err := tx.Put("sensor_observations", id, obs); err != nil {
		return err
	}
	data, _ := json.Marshal(contract.SensorEventData{Kind: contract.SensorProcessExec})
	_, err := tx.AppendEvent(contract.Event{Type: contract.EventSensorRecorded, Target: "demo-web", Subject: contract.Subject{Kind: "evidence", ID: id}, Data: data})
	return err
}

type closeView struct {
	id                        string
	revision, envelope, count int
	evidence                  []string
}

func closeIncidents(t *testing.T, e *batchEnv) map[string]closeView {
	t.Helper()
	out := map[string]closeView{}
	if err := e.st.View(func(tx *store.Tx) error {
		list, err := List(tx, "demo-web", 64)
		if err != nil {
			return err
		}
		for _, s := range list {
			cur, found, err := Current(tx, e.d, s.IncidentID)
			if err != nil || !found {
				t.Fatal("incident unreadable", s.IncidentID, found, err)
			}
			out[s.IncidentID] = closeView{s.IncidentID, cur.Revision, cur.EnvelopeRevision, cur.EvidenceCount, cur.Evidence}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func closeDrain(t *testing.T, e *batchEnv) {
	t.Helper()
	for range 16 {
		n, err := e.d.ProcessAvailable()
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			return
		}
	}
	t.Fatal("detector did not drain")
}

func closeOnly(t *testing.T, m map[string]closeView) closeView {
	t.Helper()
	if len(m) != 1 {
		t.Fatal("expected one incident", len(m))
	}
	for _, v := range m {
		return v
	}
	return closeView{}
}

// A close names the revisions its caller read. It is refused once evidence
// has arrived since, a repeat of the committed close changes nothing, and
// later activity from the source opens a new incident: the closed one never
// gains evidence.
func TestCloseRequiresCurrentRevisionsAndNeverRevives(t *testing.T) {
	e := newBatchEnv(t)
	base := time.Now()
	e.write(t, func(tx *store.Tx) error { return closeObservation(tx, 501, "pod-close", base) })
	closeDrain(t, e)
	first := closeOnly(t, closeIncidents(t, e))
	e.write(t, func(tx *store.Tx) error { return closeObservation(tx, 502, "pod-close", base.Add(time.Minute)) })
	closeDrain(t, e)
	current := closeOnly(t, closeIncidents(t, e))
	if current.id != first.id || current.count != 2 || current.envelope == first.envelope {
		t.Fatal("fixture: the second observation must join the incident", first, current)
	}
	closeWith := func(revision, envelope int) (bool, error) {
		var closed bool
		err := e.st.Update(func(tx *store.Tx) error {
			var err error
			closed, _, err = e.d.Close(tx, first.id, "pr_test", revision, envelope)
			return err
		})
		return closed, err
	}
	var changed *ErrIncidentChanged
	if _, err := closeWith(first.revision, first.envelope); !errors.As(err, &changed) || changed.Envelope != current.envelope {
		t.Fatal("a close that has not seen later evidence must be refused with the current revisions", err)
	}
	if closed, err := closeWith(current.revision, current.envelope); err != nil || !closed {
		t.Fatal("close", closed, err)
	}
	head := e.st.JournalHead()
	if closed, err := closeWith(current.revision, current.envelope); err != nil || closed {
		t.Fatal("a repeat of the committed close must change nothing", closed, err)
	}
	if e.st.JournalHead() != head {
		t.Fatal("a repeated close appended another event")
	}
	if _, err := closeWith(current.revision+1, current.envelope); !errors.As(err, &changed) {
		t.Fatal("a different close of a closed incident must be refused", err)
	}
	e.write(t, func(tx *store.Tx) error { return closeObservation(tx, 503, "pod-close", base.Add(2*time.Minute)) })
	closeDrain(t, e)
	after := closeIncidents(t, e)
	if len(after) != 2 || after[first.id].count != 2 || len(after[first.id].evidence) != 2 {
		t.Fatal("later activity must open a new incident and leave the closed one as it was", after)
	}
}

// An evaluation prepared before the close and committed after it follows the
// same ordering: it must not add to the closed incident.
func TestEvaluationPreparedBeforeCloseCommitsToANewIncident(t *testing.T) {
	e := newBatchEnv(t)
	base := time.Now()
	e.write(t, func(tx *store.Tx) error { return closeObservation(tx, 511, "pod-race", base) })
	closeDrain(t, e)
	first := closeOnly(t, closeIncidents(t, e))
	e.write(t, func(tx *store.Tx) error { return closeObservation(tx, 512, "pod-race", base.Add(time.Minute)) })
	entered, release := make(chan struct{}), make(chan struct{})
	e.d.beforeEvaluate = func(string) error { close(entered); <-release; return nil }
	finished := make(chan error, 1)
	go func() { _, err := e.d.ProcessAvailable(); finished <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("evaluation did not start")
	}
	// The batch's inputs are loaded; its commit has not happened.
	if err := e.st.Update(func(tx *store.Tx) error {
		closed, _, err := e.d.Close(tx, first.id, "pr_test", first.revision, first.envelope)
		if err == nil && !closed {
			t.Fatal("close did not take effect")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	e.d.beforeEvaluate = nil
	closeDrain(t, e)
	after := closeIncidents(t, e)
	if len(after) != 2 || after[first.id].count != 1 {
		t.Fatal("a prepared evaluation revived or extended the closed incident", after)
	}
}

// Closing an incident whose source has since started another must not detach
// the newer incident from that source.
func TestStaleCloseLeavesNewerIncidentAttached(t *testing.T) {
	e := newBatchEnv(t)
	base := time.Now().Add(-2 * time.Hour)
	e.write(t, func(tx *store.Tx) error { return closeObservation(tx, 521, "pod-stale", base) })
	closeDrain(t, e)
	old := closeOnly(t, closeIncidents(t, e))
	e.write(t, func(tx *store.Tx) error {
		return closeObservation(tx, 522, "pod-stale", base.Add(incidentIdle+time.Minute))
	})
	closeDrain(t, e)
	both := closeIncidents(t, e)
	if len(both) != 2 {
		t.Fatal("fixture: an idle source must start a second incident", both)
	}
	var newer string
	for id := range both {
		if id != old.id {
			newer = id
		}
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		_, _, err := e.d.Close(tx, old.id, "pr_test", both[old.id].revision, both[old.id].envelope)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.write(t, func(tx *store.Tx) error {
		return closeObservation(tx, 523, "pod-stale", base.Add(incidentIdle+2*time.Minute))
	})
	closeDrain(t, e)
	after := closeIncidents(t, e)
	if len(after) != 2 || after[newer].count != 2 || after[old.id].count != 1 {
		t.Fatal("the stale close detached or altered the newer incident", after)
	}
}
