package archive_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func runIndexedSweep(t *testing.T, e *env) int {
	t.Helper()
	var handler work.Handler
	for _, r := range e.ar.Runners() {
		if r.Queue == archive.QueueIndexedCustody {
			handler = r.Handle
		}
	}
	if handler == nil {
		t.Fatal("indexed control runner missing")
	}
	l, err := work.Acquire(e.st, archive.IndexedCustodyLease, "indexed-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for calls < 100 {
		var items []work.Item
		if err := e.st.View(func(tx *store.Tx) error {
			var err error
			items, err = work.Due(tx, archive.QueueIndexedCustody, e.now(), 1)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(items) == 0 {
			return calls
		}
		if err := handler(ctx, l, items[0]); err != nil {
			t.Fatal(err)
		}
		calls++
	}
	t.Fatal("indexed sweep did not settle")
	return calls
}

func TestIndexedArchiveUsesCustodyAndPreservesExactBytes(t *testing.T) {
	forBoth(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, archive.Config{IndexedWork: true, SegmentMaxAge: time.Minute})
		bodies := map[string][]byte{}
		for i := 0; i < 3; i++ {
			body := bytes.Repeat([]byte(fmt.Sprintf("indexed full bytes %d ", i)), 500)
			id := e.commit(fmt.Sprintf("/indexed/%d", i), body)
			bodies[id] = body
			if e.item(archive.QueueRecords, id) != nil || e.item(archive.QueueCustody, id) != nil {
				t.Fatal("common record still has per-record work copies")
			}
		}
		var n int
		if err := e.st.View(func(tx *store.Tx) error {
			stats, err := work.Stats(tx, archive.QueueIndexedCustody, e.now(), 100)
			n = stats.Depth
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatal("expected one shared custody timer", n)
		}
		e.archiveAll()
		for id, b := range bodies {
			e.checkCommitted(id, b)
		}
		checkPending(t, e, 0, 0)
	})
}

func TestIndexedWorkSurvivesRestartAndAdmissionDisable(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Minute})
	b := []byte("still archive this after disabling new admission")
	id := e.commit("/before-disable", b)
	e.cfg.IndexedWork = false
	e.reopen()
	if e.ar.SchedulerMode() != "draining_indexed_and_legacy" {
		t.Fatal(e.ar.SchedulerMode())
	}
	legacy := []byte("legacy path remains active")
	other := e.commit("/legacy-after-disable", legacy)
	if e.item(archive.QueueRecords, other) == nil {
		t.Fatal("disabled admission did not use legacy work")
	}
	e.archiveAll()
	e.checkCommitted(id, b)
	e.checkCommitted(other, legacy)
}

func TestIndexedPendingBecomesOverdueWithoutClaimingLoss(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, OverdueAfter: 10 * time.Minute, SegmentMaxAge: time.Hour})
	id := e.commit("/pending-indexed", []byte("pending is not lost"))
	runIndexedSweep(t, e)
	if e.custody(id).State != contract.ArchivePending {
		t.Fatal("became overdue before its bound")
	}
	e.advance(11 * time.Minute)
	runIndexedSweep(t, e)
	if e.custody(id).State != contract.ArchiveOverdue {
		t.Fatal("initial timer was lost")
	}
	e.advance(48 * time.Hour)
	runIndexedSweep(t, e)
	if e.custody(id).State != contract.ArchiveOverdue {
		t.Fatal("timeout was treated as loss")
	}
}

func TestIndexedSweepResumesBoundedPagesAcrossRestart(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, OverdueAfter: time.Minute, SegmentMaxAge: time.Hour})
	var ids []string
	for i := 0; i < 270; i++ {
		ids = append(ids, e.commit(fmt.Sprintf("/page/%d", i), []byte("body")))
	}
	e.advance(2 * time.Minute)
	var handler work.Handler
	for _, r := range e.ar.Runners() {
		if r.Queue == archive.QueueIndexedCustody {
			handler = r.Handle
		}
	}
	lease, err := work.Acquire(e.st, archive.IndexedCustodyLease, "first-page", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	item := e.item(archive.QueueIndexedCustody, "pending")
	if item == nil {
		t.Fatal("marker missing")
	}
	if err := handler(ctx, lease, *item); err != nil {
		t.Fatal(err)
	}
	marker := e.item(archive.QueueIndexedCustody, "pending")
	if marker == nil || len(marker.Payload) == 0 || marker.DueAt.After(e.now()) {
		t.Fatal("partial scan debt was hidden", marker)
	}
	e.reopen()
	if calls := runIndexedSweep(t, e); calls < 1 {
		t.Fatal("restart did not rediscover debt")
	}
	for _, id := range ids {
		if e.custody(id).State != contract.ArchiveOverdue {
			t.Fatal("pending member skipped", id)
		}
	}
}

func TestIndexedYoungGroupIsRevisitedAtBatchAge(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Minute})
	body := []byte("young group")
	id := e.commit("/young", body)
	lease := e.lease("age-test")
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	if e.custody(id).SegmentID != "" {
		t.Fatal("young incomplete batch sealed early")
	}
	e.advance(2 * time.Minute)
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	e.checkCommitted(id, body)
}

func TestIndexedDispatchCorruptionIsReported(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true})
	id := e.commit("/corrupt-dispatch", []byte("body"))
	if err := e.st.Update(func(tx *store.Tx) error {
		var c archive.Custody
		if _, err := tx.Get("custody", id, &c); err != nil {
			return err
		}
		return tx.PutRaw("custody_pending", c.PendingKey, []byte{1, 1})
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		problems, err := archive.ValidateIndexes(tx, 20)
		if err != nil {
			return err
		}
		if len(problems) == 0 {
			t.Fatal("inconsistent accelerator was accepted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Unknown representation cannot be decoded as legacy fallback.
	if err := e.st.Update(func(tx *store.Tx) error {
		raw := tx.GetRaw("custody", id)
		var c map[string]json.RawMessage
		if err := json.Unmarshal(raw, &c); err != nil {
			return err
		}
		c["dispatch"] = json.RawMessage(`"future"`)
		return tx.Put("custody", id, c)
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error { _, err := archive.GetCustody(tx, id); return err }); err == nil {
		t.Fatal("unknown dispatch silently accepted")
	}
}

func TestIndexedSparseRetryKeepsBackoffAndNewBatchAge(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Minute})
	body := bytes.Repeat([]byte("sparse retry full body "), 10000)
	id, file := e.commitTracked("/sparse-retry", body)
	e.commit("/good-in-same-segment", []byte("good"))
	held := file + ".held"
	if err := os.Rename(file, held); err != nil {
		t.Fatal(err)
	}
	e.archiveAll()
	item := e.item(archive.QueueRecords, id)
	if item == nil || !item.DueAt.After(e.now()) {
		t.Fatal("skipped record lost retry scheduling", item)
	}
	if err := os.Rename(held, file); err != nil {
		t.Fatal(err)
	}
	e.reopen() // Retry timing must survive rediscovery from the beginning.
	lease := e.lease("archiver-test")
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	if e.custody(id).SegmentID != "" {
		t.Fatal("index bypassed retry backoff")
	}
	e.advance(work.Backoff(3) + time.Second)
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	if e.custody(id).SegmentID != "" {
		t.Fatal("retry age was replaced by original custody age")
	}
	e.archiveAll()
	e.checkCommitted(id, body)
}

func TestIndexedAdmissionCoexistsWithOlderQueuedWork(t *testing.T) {
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Minute})
	oldBody := []byte("old pending work")
	old := e.commit("/older-queued", oldBody)
	e.cfg.IndexedWork = true
	e.reopen()
	newBody := []byte("new indexed work")
	fresh := e.commit("/new-indexed", newBody)
	if e.item(archive.QueueRecords, old) == nil || e.item(archive.QueueRecords, fresh) != nil {
		t.Fatal("mixed representation fixture failed")
	}
	e.archiveAll()
	e.checkCommitted(old, oldBody)
	e.checkCommitted(fresh, newBody)
}

func TestIndexedEarlierArrivalRewindsDurableDiscovery(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Minute})
	first := e.commit("/first", []byte("first"))
	e.archiveAll()
	// Discovery has advanced past first. Insert a backdated platform queue
	// time, drop all wakeup hints, then call only the periodic worker step.
	e.advance(-10 * time.Minute)
	body := []byte("earlier queued arrival")
	id := e.commit("/earlier", body)
	if e.custody(id).QueuedAt.After(e.custody(first).QueuedAt) {
		t.Fatal("fixture was not earlier")
	}
	e.advance(2 * time.Minute)
	if err := e.step(e.lease("archiver-test")); err != nil {
		t.Fatal(err)
	}
	e.checkCommitted(id, body)
}

func TestPendingOverviewRejectsMalformedKeysWithoutPanic(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true})
	if err := e.st.Update(func(tx *store.Tx) error { return tx.PutRaw("custody_pending", "short", nil) }); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error { _, err := archive.Overview(tx, e.now(), 100); return err }); err == nil {
		t.Fatal("malformed pending key accepted")
	}
}

func TestIndexedRetiredMemberDoesNotBlockOtherPendingWork(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Second})
	expired := e.commit("/retired-before-discovery", []byte("expired"))
	activeBody := []byte("active")
	active := e.commit("/still-active", activeBody)
	if err := e.st.Update(func(tx *store.Tx) error {
		_, err := tx.ExpireRaw(expired, "controlled retirement before claim")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.archiveAll()
	if e.custody(expired).SegmentID != "" {
		t.Fatal("retired record was adopted into a new segment")
	}
	if err := e.st.View(func(tx *store.Tx) error {
		return tx.ForEach("archive_segments", "", "", func(_ string, raw []byte) error {
			var seg archive.Segment
			if err := json.Unmarshal(raw, &seg); err != nil {
				return err
			}
			for _, sk := range seg.Skipped {
				if sk.EvidenceID == expired {
					t.Fatal("retired member entered a new segment before compensation")
				}
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	e.checkCommitted(active, activeBody)
}

func TestIndexedRetiredDeferredAnchorDoesNotPoisonTheCursor(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Minute})
	id := e.commit("/deferred-then-retired", []byte("body"))
	lease := e.lease("archiver-test")
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error {
		var c archive.Custody
		if _, err := tx.Get("custody", id, &c); err != nil {
			return err
		}
		if _, err := tx.ExpireRaw(id, "controlled retirement"); err != nil {
			return err
		}
		if err := tx.Delete("custody_pending", c.PendingKey); err != nil {
			return err
		}
		if err := archive.DeleteCustody(tx, id); err != nil {
			return err
		}
		return tx.ExpireDerived(id, "controlled retirement")
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(2 * time.Minute)
	for i := 0; i < 2; i++ {
		if err := e.step(lease); err != nil {
			t.Fatalf("retired anchor broke discovery: %v", err)
		}
	}
	body := []byte("later")
	fresh := e.commit("/after-retired-anchor", body)
	e.archiveAll()
	e.checkCommitted(fresh, body)
}

func TestIndexedBulkAndControlConsequencesRequireCurrentLeases(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Second, OverdueAfter: time.Minute})
	id := e.commit("/fenced-indexed", []byte("body"))
	e.advance(2 * time.Minute)
	old := e.lease("old-index-worker")
	if _, err := work.Takeover(e.st, archive.LeaseName, "new-index-worker", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := e.step(old); !errors.Is(err, work.ErrLeaseLost) {
		t.Fatal("stale bulk owner was accepted", err)
	}
	if e.custody(id).SegmentID != "" {
		t.Fatal("stale bulk owner claimed membership")
	}
	lease, err := work.Acquire(e.st, archive.IndexedCustodyLease, "old-control", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := work.Takeover(e.st, archive.IndexedCustodyLease, "new-control", time.Hour); err != nil {
		t.Fatal(err)
	}
	it := e.item(archive.QueueIndexedCustody, "pending")
	for _, r := range e.ar.Runners() {
		if r.Queue == archive.QueueIndexedCustody {
			if err := r.Handle(ctx, lease, *it); !errors.Is(err, work.ErrLeaseLost) {
				t.Fatal("stale control owner accepted", err)
			}
		}
	}
	if e.custody(id).State != contract.ArchivePending {
		t.Fatal("stale control owner published overdue")
	}
}

func TestIndexedAssignedPrefixesDoNotHideLaterPendingWork(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Second, SegmentMaxRecords: 128})
	sensorArchiveRecords(t, e, 4096)
	e.ar.Faults = &archive.Faults{AfterSeal: func() error { return fmt.Errorf("controlled uploader pause") }}
	e.advance(2 * time.Second)
	if err := e.step(e.lease("archiver-test")); err != nil {
		t.Fatal(err)
	}
	e.reopen()
	e.ar.Faults = &archive.Faults{AfterSeal: func() error { return fmt.Errorf("controlled uploader pause") }}
	e.advance(time.Second)
	id := e.commit("/after-assigned-prefix", []byte("later"))
	e.advance(2 * time.Second)
	lease := e.lease("archiver-test")
	for i := 0; i < 3 && e.custody(id).SegmentID == ""; i++ {
		if err := e.step(lease); err != nil {
			t.Fatal(err)
		}
	}
	if e.custody(id).SegmentID == "" {
		t.Fatal("bounded assigned-prefix scans starved later pending work")
	}
}

// TLC found that an old deferred deadline could overwrite admission's rewind
// for an earlier insertion. The live record then lay below both cursor paths.
func TestIndexedDeferredDeadlineCannotUndoAnEarlierArrivalRewind(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Minute})
	laterBody := []byte("later deferred record")
	later := e.commit("/deferred-before-rewind", laterBody)
	lease := e.lease("archiver-test")
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	e.advance(-10 * time.Minute)
	earlierBody := []byte("earlier arrival must remain discoverable")
	earlier := e.commit("/arrival-before-deferred-anchor", earlierBody)
	e.advance(12 * time.Minute)
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	if e.custody(earlier).State != contract.ArchiveCommitted {
		t.Fatal("deferred deadline overwrote the earlier-arrival rewind")
	}
	e.checkCommitted(earlier, earlierBody)
	e.checkCommitted(later, laterBody)
}

func TestIndexedCursorRechecksAfterConcurrentEarlierInsertion(t *testing.T) {
	t.Setenv("SENTRY_TEST_WRITER_LANES", "3")
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Minute, SegmentMaxRecords: 1})
	if e.dsn == "" {
		t.Skip("requires real PostgreSQL three-writer overlap")
	}
	ids := sensorArchiveRecords(t, e, 1)
	old := ids[0]
	rec, _, err := e.st.RawSensorRecord(old)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for seq := uint64(2); seq < 4096; seq++ {
		rec.Identity.Sequence = seq
		if rec.Identity.EvidenceID() < old {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("fixture could not find an earlier key at the same queue time")
	}
	rec.Source.NativeID = "concurrent-earlier"
	rec.Exec.Process.ExecID = "concurrent-earlier"
	if err := rec.Validate(); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	var attempts atomic.Int32
	e.ar.Faults = &archive.Faults{AfterIndexedScan: func() error {
		if attempts.Add(1) == 1 {
			close(entered)
			<-release
		}
		return nil
	}}
	done := make(chan error, 1)
	lease := e.lease("archiver-test")
	go func() { done <- e.step(lease) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		unblock()
		<-done
		t.Fatal("bulk scan did not pause")
	}
	type result struct {
		items []store.CommitResult
		err   error
	}
	produced := make(chan result, 1)
	go func() {
		b := store.ProducerBinding{Principal: "pr_bbbbbbbbbbbbbbbbbbbbbbbbbb", Target: "demo-web", Producer: "sensor-bulk"}
		r, err := e.st.CommitSensorRecords(b, []*contract.SensorRecord{rec}, []store.SensorHook{e.ar.ExtendSensor})
		produced <- result{r, err}
	}()
	select {
	case r := <-produced:
		if r.err != nil || len(r.items) != 1 || r.items[0].Err != nil {
			unblock()
			<-done
			t.Fatal("earlier insertion failed", r.err, r.items)
		}
	case <-time.After(5 * time.Second):
		unblock()
		<-done
		<-produced
		t.Fatal("producer could not commit during overlapping control scan")
	}
	unblock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if attempts.Load() < 2 {
		t.Fatal("fixture did not force a SERIALIZABLE recheck", attempts.Load())
	}
	for _, id := range []string{old, rec.Identity.EvidenceID()} {
		if e.custody(id).State != contract.ArchiveCommitted {
			t.Fatal("earlier insertion was skipped", id)
		}
	}
}

func TestIndexedAssignedUncommittedRecordsRemainPending(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Second})
	id := e.commit("/assigned-still-pending", []byte("copy must remain pending until commitment"))
	e.ar.Faults = &archive.Faults{AfterSeal: func() error { return fmt.Errorf("controlled uncommitted segment") }}
	e.advance(2 * time.Second)
	if err := e.step(e.lease("archiver-test")); err != nil {
		t.Fatal(err)
	}
	c := e.custody(id)
	if c.SegmentID == "" || c.State != contract.ArchivePending {
		t.Fatal("fixture was not assigned and pending", c)
	}
	checkPending(t, e, 1, 2*time.Second)
	if e.item(archive.QueueSegments, c.SegmentID) == nil {
		t.Fatal("unfinished external work disappeared")
	}
}

func TestIndexedNewArrivalFillsDeferredGroupBeforeAgeDeadline(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Hour, SegmentMaxRecords: 2})
	one := e.commit("/deferred-one", []byte("one"))
	lease := e.lease("archiver-test")
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	if e.custody(one).SegmentID != "" {
		t.Fatal("incomplete young group sealed")
	}
	e.advance(time.Second)
	two := e.commit("/fills-young-group", []byte("two"))
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{one, two} {
		if e.custody(id).State != contract.ArchiveCommitted {
			t.Fatal("new arrival did not reconsider the deferred full group", id)
		}
	}
}

func TestIndexedResolvedDeferredAnchorIsReplacedByRemainingYoungWork(t *testing.T) {
	e := newEnv(t, "local", archive.Config{IndexedWork: true, SegmentMaxAge: time.Hour, SegmentMaxRecords: 2})
	first := e.commit("/first-class", []byte("first"))
	e.advance(time.Second)
	other := e.commit("/other-class", []byte("other"))
	if err := e.st.Update(func(tx *store.Tx) error {
		c, err := archive.GetCustody(tx, other)
		if err != nil {
			return err
		}
		c.Class = "other"
		return tx.Put("custody", other, c)
	}); err != nil {
		t.Fatal(err)
	}
	lease := e.lease("archiver-test")
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Second)
	third := e.commit("/fills-first-class", []byte("third"))
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	if e.custody(first).State != contract.ArchiveCommitted || e.custody(third).State != contract.ArchiveCommitted {
		t.Fatal("first class did not fill")
	}
	if err := e.step(lease); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		var cursor struct{ Deferred string }
		if _, err := tx.Get("archive_meta", "indexed_cursor", &cursor); err != nil {
			return err
		}
		if !strings.HasSuffix(cursor.Deferred, other) {
			t.Fatal("resolved anchor was retained instead of remaining young work", cursor.Deferred)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
