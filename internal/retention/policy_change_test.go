package retention_test

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// handle runs one retention item now, outside the run loop.
func (e *env) handle(key string) {
	e.t.Helper()
	l, err := work.Acquire(e.st, retention.LeaseName, "retention-test", 365*24*time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	var it *work.Item
	e.st.View(func(tx *store.Tx) error { it, _ = work.Get(tx, retention.Queue, key); return nil })
	if it == nil {
		e.t.Fatalf("no retention item %s", key)
	}
	if err := e.ret.Handle(ctx, l, *it); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) kick() {
	e.t.Helper()
	if err := e.st.Update(func(tx *store.Tx) error {
		return work.Enqueue(tx, retention.Queue, work.LaneBulk, "t:demo-web", e.now(), nil)
	}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) disabled() contract.RetentionPolicySpec {
	spec := e.spec(time.Hour, 1000*time.Hour)
	spec.Enabled = false
	return spec
}

// E03-A26 (SC-10, SL-01): the derived deletion's dispatch checks the
// current policy too; a longer derived period applied after planning keeps
// the projection until it passes. (KS-19 Q-01: derived data expires
// outright in the transaction that selects it while the pass's policy is
// current; a revision applied after the pass read its policy leaves the
// derived deletion planned under the old one, and dispatch checks it.)
func TestPolicyChangeBeforeDerivedDispatch(t *testing.T) {
	e := newEnv(t)
	id := e.commit("/derived", []byte("derived synthetic body"))
	e.archiveAll()
	e.apply(e.spec(time.Hour, 2*time.Hour))
	e.advance(90 * time.Minute)
	e.run()
	if err := e.readErr(id); !errors.Is(err, store.ErrExpired) {
		t.Fatalf("raw expiry: %v", err)
	}
	e.advance(90 * time.Minute) // the derived period has passed under revision 1
	changed := false
	e.ret.Faults = &retention.Faults{BeforePlan: func() error {
		if !changed {
			changed = true
			e.apply(e.spec(time.Hour, 100*time.Hour))
		}
		return nil
	}}
	e.kick()
	e.run()
	if _, found, _ := e.st.Observation(id); !found {
		t.Fatal("projection deleted after the derived period was extended")
	}
	in, _ := e.ret.GetIntent(retention.KindDerived, id)
	if in == nil || in.State != contract.IntentCancelled || !strings.Contains(in.Reason, "not eligible under policy revision 2") {
		t.Fatalf("derived intent %+v", in)
	}
	e.ret.Faults = nil
	e.advance(100 * time.Hour)
	e.kick()
	e.run()
	if _, found, _ := e.st.Observation(id); found {
		t.Fatal("projection survived the extended derived period")
	}
	if in, _ := e.ret.GetIntent(retention.KindDerived, id); in == nil || in.State != contract.IntentDone || in.Policy != 2 {
		t.Fatalf("derived intent after the extended period %+v", in)
	}
}

// E03-A26 (SC-10, SL-01): intents planned before a crash and resumed after
// a restart are dispatched only under the policy current at dispatch: a
// disabling revision cancels them, and a later enabling revision plans the
// record again.
func TestResumedPlannedWorkFollowsTheCurrentPolicy(t *testing.T) {
	e := newEnv(t)
	ids := []string{e.commit("/resumed/1", []byte("resumed one")), e.commit("/resumed/2", []byte("resumed two"))}
	e.archiveAll()
	e.apply(e.spec(time.Hour, 1000*time.Hour))
	e.advance(2 * time.Hour)
	crash := errors.New("crash before dispatch")
	e.ret.Faults = &retention.Faults{BeforeDispatch: func() error { return crash }}
	e.run()
	for _, id := range ids {
		if in, _ := e.ret.GetIntent(retention.KindRaw, id); in == nil || in.State != contract.IntentPlanned {
			t.Fatalf("planned intent before the restart %+v", in)
		}
	}
	e.reopen()
	e.apply(e.disabled())
	e.advance(2 * time.Minute)
	e.run()
	for _, id := range ids {
		if err := e.readErr(id); err != nil {
			t.Fatalf("record after retention was disabled: %v", err)
		}
		in, _ := e.ret.GetIntent(retention.KindRaw, id)
		if in == nil || in.State != contract.IntentCancelled || !strings.Contains(in.Reason, "disabled") {
			t.Fatalf("resumed intent under a disabled policy %+v", in)
		}
	}
	pol, err := e.ret.Policy(e.custody, "demo-web")
	if err != nil || pol.Revision != 2 || pol.Status.Planned != 0 || pol.Status.Dispatched != 0 || pol.Status.Cancelled != 2 {
		t.Fatalf("status under a disabled policy %+v %v", pol.Status, err)
	}
	e.apply(e.spec(time.Hour, 1000*time.Hour))
	e.run()
	for _, id := range ids {
		if err := e.readErr(id); !errors.Is(err, store.ErrExpired) {
			t.Fatalf("record after retention was enabled again: %v", err)
		}
		if in, _ := e.ret.GetIntent(retention.KindRaw, id); in == nil || in.State != contract.IntentDone || in.Policy != 3 {
			t.Fatalf("intent under the new revision %+v", in)
		}
	}
}

// E03-A26 (SC-10, SL-01): a policy change cannot undo a dispatched
// deletion: the record already reads as expired, and the postponed file
// removal finishes under a disabled policy.
func TestDispatchedDeletionFinishesAfterPolicyChange(t *testing.T) {
	e := newEnv(t)
	id := e.commit("/dispatched", []byte("dispatched body"))
	e.archiveAll()
	e.apply(e.spec(time.Hour, 1000*time.Hour))
	e.advance(2 * time.Hour)
	body, err := e.st.OpenBody(id, contract.PartRequestBody)
	if err != nil {
		t.Fatal(err)
	}
	e.run()
	if in, _ := e.ret.GetIntent(retention.KindRaw, id); in == nil || in.State != contract.IntentDispatched {
		t.Fatalf("intent under a reader %+v", in)
	}
	e.apply(e.disabled())
	io.Copy(io.Discard, body)
	body.Close()
	if err := e.readErr(id); !errors.Is(err, store.ErrExpired) {
		t.Fatalf("dispatched record after retention was disabled: %v", err)
	}
	e.advance(2 * time.Minute)
	e.run()
	if in, _ := e.ret.GetIntent(retention.KindRaw, id); in == nil || in.State != contract.IntentDone {
		t.Fatalf("dispatched intent under a disabled policy %+v", in)
	}
	if n := e.blobFiles(); n != 0 {
		t.Fatalf("%d blob files remain", n)
	}
}

// E03-A26 (SC-10, SL-01): a segment deletion is not started while
// retention is disabled; the check waits and deletes the exact versions
// once a policy enables deletion again.
func TestSegmentDeletionWaitsWhileRetentionIsDisabled(t *testing.T) {
	e := newEnv(t)
	id := e.commit("/segment", []byte("segment body"))
	e.archiveAll()
	seg := e.segmentOf(id)
	e.apply(e.spec(time.Hour, 1000*time.Hour))
	e.advance(2 * time.Hour)
	// The pass expires the record and queues its segment's check.
	e.handle("t:demo-web")
	if err := e.readErr(id); !errors.Is(err, store.ErrExpired) {
		t.Fatalf("raw expiry: %v", err)
	}
	e.apply(e.disabled())
	e.run()
	vs := e.versions()
	if !vs[seg.ObjectKey+"@"+seg.VersionID] || !vs[seg.ManifestKey+"@"+seg.ManifestVer] {
		t.Fatal("segment versions deleted while retention was disabled")
	}
	if in, _ := e.ret.GetIntent(retention.KindSegment, seg.ID); in != nil {
		t.Fatalf("segment intent while disabled %+v", in)
	}
	var waiting *work.Item
	e.st.View(func(tx *store.Tx) error { waiting, _ = work.Get(tx, retention.Queue, "s:"+seg.ID); return nil })
	if waiting == nil {
		t.Fatal("the segment check was dropped while retention was disabled")
	}
	e.apply(e.spec(time.Hour, 1000*time.Hour))
	e.advance(2 * time.Minute)
	e.run()
	vs = e.versions()
	if vs[seg.ObjectKey+"@"+seg.VersionID] || vs[seg.ManifestKey+"@"+seg.ManifestVer] {
		t.Fatal("segment versions kept after retention was enabled again")
	}
	if in, _ := e.ret.GetIntent(retention.KindSegment, seg.ID); in == nil || in.State != contract.IntentDone || in.Policy != 3 {
		t.Fatalf("segment intent %+v", in)
	}
}

// E03-A26 (SC-10, SL-05): a second gateway replays spooled records in one
// batch after retention planned past their observation time. The clock
// only moves forward. The late records wait while their archive
// commitment is pending, then their raw and derived data expire like any
// other record's.
func TestLateSpoolReplayExpires(t *testing.T) {
	e := newEnv(t)
	start := e.now()
	first := e.commit("/first", []byte("first body"))
	e.archiveAll()
	e.apply(e.spec(time.Hour, 2*time.Hour))
	e.advance(3 * time.Hour)
	e.run()
	if _, found, _ := e.st.Observation(first); found {
		t.Fatal("first record's projection survived its derived period")
	}
	b2 := store.ProducerBinding{Principal: "pr_bbbbbbbbbbbbbbbbbbbbbbbbbb", Target: "demo-web", Producer: "gw-2"}
	epoch2 := "retepoch0000000000bbbb"
	if _, err := e.st.RegisterEpoch(b2, epoch2); err != nil {
		t.Fatal(err)
	}
	var recs []*contract.ProducerRecord
	for i := 1; i <= 3; i++ {
		recs = append(recs, e.stage(b2, epoch2, uint64(i), start.Add(-time.Duration(i)*time.Minute), fmt.Sprintf("/spooled/%d", i), []byte(fmt.Sprintf("spooled body %d", i))))
	}
	res, err := e.st.CommitRecords(b2, recs, e.ing.Project)
	if err != nil {
		t.Fatal(err)
	}
	var late []string
	for _, r := range res {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
		if !r.Receipt.LocalDurableAt.After(start.Add(time.Hour)) {
			t.Fatal("the platform clock moved backwards")
		}
		late = append(late, r.Receipt.EvidenceID)
	}
	// Archive-pending records wait.
	e.kick()
	e.run()
	for _, id := range late {
		if err := e.readErr(id); err != nil {
			t.Fatalf("late record before its archive commitment: %v", err)
		}
	}
	e.archiveAll()
	e.kick()
	e.run()
	for _, id := range late {
		if err := e.readErr(id); !errors.Is(err, store.ErrExpired) {
			t.Fatalf("late record after its archive commitment: %v", err)
		}
		if _, found, _ := e.st.Observation(id); found {
			t.Fatal("late record's projection survived its derived period")
		}
		obs := recs[0].ObservedAt
		var tomb *store.Tombstone
		e.st.View(func(tx *store.Tx) error { tomb, _ = tx.RecordTombstone(id); return nil })
		if tomb == nil || tomb.DerivedExpiredAt == nil || tomb.ObservedAt.After(obs) || tomb.ObservedAt.Before(start.Add(-3*time.Minute)) {
			t.Fatalf("tombstone %+v", tomb)
		}
	}
}
