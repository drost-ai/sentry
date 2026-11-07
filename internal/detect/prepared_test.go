package detect

import (
	"bytes"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func TestEvaluationPreparationLeavesCatalogWriterAvailable(t *testing.T) {
	e := newBatchEnv(t)
	e.write(t, func(tx *store.Tx) error { _, err := batchObservation(tx, 401, true); return err })
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	e.d.beforeEvaluate = func(string) error { close(entered); <-release; return nil }
	finished := make(chan error, 1)
	go func() { _, err := e.d.ProcessAvailable(); finished <- err }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("evaluation did not start")
	}
	other := make(chan error, 1)
	go func() {
		other <- e.st.Update(func(tx *store.Tx) error { return tx.PutRaw("test", "while-evaluating", []byte("committed")) })
	}()
	select {
	case err := <-other:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		unblock()
		<-finished
		t.Fatal("catalog writer blocked by pure evaluation")
	}
	unblock()
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if e.escalations != 1 {
		t.Fatal("preparation changed detection", e.escalations)
	}
}

func TestPreparedEvaluationStillRequiresCurrentLease(t *testing.T) {
	e := newBatchEnv(t)
	e.write(t, func(tx *store.Tx) error { _, err := batchObservation(tx, 402, true); return err })
	e.d.beforeEvaluate = func(string) error {
		_, err := work.Takeover(e.st, LeaseName, "replacement-during-preparation", time.Minute)
		return err
	}
	n, err := e.d.ProcessAvailable()
	if !errors.Is(err, work.ErrLeaseLost) || n != 0 || e.checkpoint(t) != 0 || e.escalations != 0 {
		t.Fatalf("prepared findings bypassed current lease: n=%d cp=%d esc=%d err=%v", n, e.checkpoint(t), e.escalations, err)
	}
}

func preparedHTTPFixture(t *testing.T, e *batchEnv) (*Input, preparedRules) {
	t.Helper()
	at := time.Now()
	in := &Input{EvidenceID: batchID(403), Target: "demo-web", SourceKey: "client:127.0.0.1", RequestID: contract.NewID("rq"), ObservedAt: at, LocalDurableAt: at, Method: "POST", RawPath: "/", DecodedPath: "/", Canonical: "/", PathOK: true, RequestBody: []byte("q=;id&v=' or '1'='1"), Status: 200, Origin: contract.OriginUpstream}
	p := evaluatePrepared(in)
	if len(p.findings) < 2 {
		t.Fatal("fixture needs multiple real findings", p.findings)
	}
	e.write(t, func(tx *store.Tx) error {
		return tx.Put(bucketTxRules, in.Target+"\x00"+in.RequestID, map[string]bool{p.findings[0].RuleID: true})
	})
	return in, p
}
func remainingPreparedRules(p preparedRules) map[string]bool {
	fired := map[string]bool{}
	for _, f := range p.findings[1:] {
		fired[f.RuleID] = true
	}
	return fired
}
func assertOnlyFirstPreparedFinding(t *testing.T, tx *store.Tx, id string, p preparedRules) error {
	t.Helper()
	var inc incidentState
	found, err := tx.Get(bucketHead, id, &inc)
	if err != nil {
		return err
	}
	if !found || len(inc.Signals) != 1 || inc.Signals[p.findings[0].RuleID] == nil {
		t.Fatalf("retry lost or replaced original findings: %+v", inc.Signals)
	}
	return nil
}

func TestPreparedFindingsSurviveAbortedApply(t *testing.T) {
	e := newBatchEnv(t)
	in, p := preparedHTTPFixture(t, e)
	before, _ := json.Marshal(p.findings)
	abort := errors.New("abort prepared application")
	err := e.st.Update(func(tx *store.Tx) error {
		esc, err := e.d.apply(tx, in, p)
		if err != nil {
			return err
		}
		if esc == nil {
			t.Fatal("fixture did not apply its second finding")
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	after, _ := json.Marshal(p.findings)
	if !bytes.Equal(before, after) {
		t.Fatal("aborted application mutated prepared findings")
	}
	e.write(t, func(tx *store.Tx) error {
		return tx.Put(bucketTxRules, in.Target+"\x00"+in.RequestID, remainingPreparedRules(p))
	})
	e.write(t, func(tx *store.Tx) error {
		esc, err := e.d.apply(tx, in, p)
		if err != nil {
			return err
		}
		if esc == nil {
			t.Fatal("retry lost original first finding")
		}
		return assertOnlyFirstPreparedFinding(t, tx, esc.IncidentID, p)
	})
}

func TestPreparedFindingsSurviveActualPostgresRetry(t *testing.T) {
	e := newBatchEnv(t)
	if e.db == nil {
		t.Skip("actual PostgreSQL commit retry")
	}
	in, p := preparedHTTPFixture(t, e)
	before, _ := json.Marshal(p.findings)
	incidentID := contract.DerivedID("in", "drost.sentry.incident.v1", in.Target, in.SourceKey, p.ruleSet, in.EvidenceID)
	// The first apply writes the rules row, so a second connection cannot
	// change it while that attempt waits inside its deferred commit trigger.
	// That creates a row-lock/advisory-lock cycle in the test itself. Force a
	// real 40001 at commit, then install the different fixture state in the
	// retried transaction before applying the same immutable findings again.
	probe := e.db.FailCommitOnce(t, "detect_batch", bucketHead, []byte(incidentID), nil)
	attempts := 0
	err := e.st.Update(func(tx *store.Tx) error {
		attempts++
		if attempts > 1 {
			if err := tx.Put(bucketTxRules, in.Target+"\x00"+in.RequestID, remainingPreparedRules(p)); err != nil {
				return err
			}
		}
		esc, err := e.d.apply(tx, in, p)
		if err != nil {
			return err
		}
		if esc == nil {
			return errors.New("retry lost prepared findings")
		}
		return nil
	})
	probe.Wait(t)
	if attempts < 2 {
		t.Fatal("fixture did not exercise a real PostgreSQL retry", attempts)
	}
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(p.findings)
	if !bytes.Equal(before, after) {
		t.Fatal("serialization retry mutated prepared findings")
	}
	if err := e.st.View(func(tx *store.Tx) error { return assertOnlyFirstPreparedFinding(t, tx, incidentID, p) }); err != nil {
		t.Fatal(err)
	}
}
