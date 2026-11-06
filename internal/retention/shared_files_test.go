package retention_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func TestSharedFileNoGarbageCompletionCannotConsumeCoalescedExpiry(t *testing.T) {
	e := newEnv(t)
	e.shared = true
	e.reopen()
	id := e.commitInline("/shared-gc-freshness", []byte("all bytes kept"))
	var file string
	if err := e.st.View(func(tx *store.Tx) error {
		return tx.ForEach("shared_catalog_files", "", "", func(k string, _ []byte) error { file = k; return nil })
	}); err != nil {
		t.Fatal(err)
	}
	if file == "" {
		t.Fatal("shared publication did not produce a file")
	}
	e.advance(31 * time.Second)
	lease, err := work.Acquire(e.st, retention.SharedLeaseName, "shared-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Reproduce an already queued no-garbage inspection (for example an
	// initial inspection migrated from a predecessor), without adding such
	// jobs for every fresh publication.
	if err := e.st.Update(func(tx *store.Tx) error {
		return work.Enqueue(tx, retention.SharedQueue, work.LaneBulk, "f:"+file, e.now(), nil)
	}); err != nil {
		t.Fatal(err)
	}
	var before *work.Item
	if err := e.st.View(func(tx *store.Tx) error {
		var err error
		before, err = work.Get(tx, retention.SharedQueue, "f:"+file)
		return err
	}); err != nil || before == nil {
		t.Fatal("shared cleanup work missing", err)
	}
	e.ret.Faults = &retention.Faults{BeforeSharedComplete: func() error {
		return e.st.Update(func(tx *store.Tx) error { _, err := tx.ExpireRaw(id, "expiry after no-garbage inspection"); return err })
	}}
	err = e.ret.Handle(ctx, lease, *before)
	if !errors.Is(err, work.ErrItemChanged) {
		t.Fatal("stale no-garbage result consumed new expiry", err)
	}
	var current *work.Item
	if err := e.st.View(func(tx *store.Tx) error {
		var err error
		current, err = work.Get(tx, retention.SharedQueue, "f:"+file)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if current == nil || current.ID != before.ID || !current.DueAt.Equal(before.DueAt) {
		t.Fatal("fixture did not preserve identical coalesced work", current, before)
	}
	e.ret.Faults = nil
	if err := e.ret.Handle(ctx, lease, *current); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		if tx.GetRaw("shared_catalog_files", file) != nil {
			t.Fatal("retired shared file remained")
		}
		current, err = work.Get(tx, retention.SharedQueue, "f:"+file)
		return err
	}); err != nil || current != nil {
		t.Fatal("current cleanup did not complete", current, err)
	}
}

func TestSharedFileProducerSchedulesOnlyRetirementWork(t *testing.T) {
	e := newEnv(t)
	e.shared = true
	e.reopen()
	id := e.commitInline("/one-shared-file", []byte("body"))
	count := func() (files, jobs, ordinary int) {
		t.Helper()
		err := e.st.View(func(tx *store.Tx) error {
			if err := tx.ForEach("shared_catalog_files", "", "", func(k string, raw []byte) error {
				var row struct {
					File struct {
						ID string `json:"file_id"`
					} `json:"file"`
				}
				if err := json.Unmarshal(raw, &row); err != nil {
					return err
				}
				if row.File.ID != k {
					t.Fatal("file metadata mismatch")
				}
				files++
				return nil
			}); err != nil {
				return err
			}
			if err := tx.ForEach("work_items", retention.SharedQueue+"\x00f:", "", func(_ string, _ []byte) error { jobs++; return nil }); err != nil {
				return err
			}
			return tx.ForEach("work_items", retention.Queue+"\x00f:", "", func(_ string, _ []byte) error { ordinary++; return nil })
		})
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	if files, jobs, ordinary := count(); files != 2 || jobs != 0 || ordinary != 0 {
		t.Fatal("fresh files must not schedule no-garbage work", files, jobs, ordinary)
	}
	if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.ExpireRaw(id, "first member retirement"); return err }); err != nil {
		t.Fatal(err)
	}
	if files, jobs, ordinary := count(); files != 2 || jobs != 2 || ordinary != 0 {
		t.Fatal("retirement must schedule exactly each affected file on its own queue", files, jobs, ordinary)
	}
	if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.ExpireRaw(id, "duplicate retirement"); return err }); err != nil {
		t.Fatal(err)
	}
	if _, jobs, ordinary := count(); jobs != 2 || ordinary != 0 {
		t.Fatal("duplicate retirement amplified work", jobs, ordinary)
	}
}

func TestSharedCompactionPreservesRealHoldAndRawBody(t *testing.T) {
	e := newEnv(t)
	e.shared = true
	e.reopen()
	payloads := [][]byte{[]byte("ordinary complete raw body"), []byte("held complete raw body")}
	var parts []store.InlineBlob
	var records []*contract.ProducerRecord
	for i, body := range payloads {
		e.seq++
		seq := e.seq
		parts = append(parts, store.InlineBlob{Epoch: e.epoch, Seq: seq, Part: contract.PartRequestBody, SHA256: sum(body), Data: body})
		records = append(records, record(e.binding, e.epoch, seq, e.now(), fmt.Sprintf("/shared-hold/%d", i), body))
	}
	stage, err := e.st.StageBlobs(e.binding, parts)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range stage {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
	}
	published, err := e.st.CommitRecords(e.binding, records, e.ing.Project)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range published {
		if r.Err != nil {
			t.Fatal(r.Err)
		}
	}
	var originalFiles []string
	if err := e.st.View(func(tx *store.Tx) error {
		return tx.ForEach("shared_catalog_files", "", "", func(k string, _ []byte) error { originalFiles = append(originalFiles, k); return nil })
	}); err != nil {
		t.Fatal(err)
	}
	if len(originalFiles) != 2 {
		t.Fatal("fixture must share an envelope file and a body file", originalFiles)
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, 10*time.Hour))
	hold, err := e.ret.PlaceHold(e.custody, contract.HoldRequest{Target: "demo-web", EvidenceIDs: []string{published[1].Receipt.EvidenceID}, Reason: "physical sharing must preserve evidence", IdempotencyKey: "shared-hold-0001"})
	if err != nil || hold.Records[0].Outcome != "held" {
		t.Fatal(hold, err)
	}
	e.advance(2 * time.Hour)
	e.run()
	if err := e.readErr(published[0].Receipt.EvidenceID); !errors.Is(err, store.ErrExpired) {
		t.Fatal("ordinary member did not expire", err)
	}
	reader, err := e.st.OpenBody(published[1].Receipt.EvidenceID, contract.PartRequestBody)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(reader)
	verified := reader.Verified()
	reader.Close()
	if err != nil || !verified || !bytes.Equal(body, payloads[1]) {
		t.Fatal("hold lost exact shared raw bytes", body, err)
	}
	for _, old := range originalFiles {
		if _, err := os.Stat(filepath.Join(e.dir, "blobs", old[3:5], old+".ssb")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("protected member pinned expired neighbor's old file", old, err)
		}
	}
	if err := e.readErr(published[1].Receipt.EvidenceID); err != nil {
		t.Fatal("held envelope unavailable", err)
	}
}

func TestSharedCollectorStallDoesNotHoldTargetExpiry(t *testing.T) {
	e := newEnv(t)
	e.shared = true
	e.reopen()
	first := e.commitInline("/collector-first", []byte("first body"))
	e.commitInline("/target-must-progress", []byte("second body"))
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.ExpireRaw(first, "prepare collector work"); return err }); err != nil {
		t.Fatal(err)
	}
	physicalLease, err := work.Acquire(e.st, retention.SharedLeaseName, "stalled-collector", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	targetLease, err := work.Acquire(e.st, retention.LeaseName, "target-expiry", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var physical, target *work.Item
	if err := e.st.View(func(tx *store.Tx) error {
		items, err := work.Due(tx, retention.SharedQueue, e.now(), 1)
		if err != nil {
			return err
		}
		if len(items) != 1 {
			t.Fatal("missing independent physical work")
		}
		physical = &items[0]
		target, err = work.Get(tx, retention.Queue, "t:demo-web")
		return err
	}); err != nil || target == nil {
		t.Fatal("missing independent target work", err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(release) }) }
	defer finish()
	e.ret.Faults = &retention.Faults{BeforeSharedComplete: func() error { close(started); <-release; return nil }}
	physicalDone := make(chan error, 1)
	go func() { physicalDone <- e.ret.Handle(ctx, physicalLease, *physical) }()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("collector did not reach completion barrier")
	}
	logicalDone := make(chan error, 1)
	go func() { logicalDone <- e.ret.Handle(ctx, targetLease, *target) }()
	select {
	case err := <-logicalDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("physical collector stalled logical expiry")
	}
	if e.ret.Stats().RawExpired == 0 {
		t.Fatal("target made no expiry progress")
	}
	finish()
	if err := <-physicalDone; err != nil {
		t.Fatal(err)
	}
}

func TestLegacySharedFileJobDrainsAndRetirementSurvivesRestart(t *testing.T) {
	e := newEnv(t)
	e.shared = true
	e.reopen()
	id := e.commitInline("/old-collector-job", []byte("original raw payload"))
	var file string
	if err := e.st.Update(func(tx *store.Tx) error {
		if err := tx.ForEach("shared_catalog_files", "", "", func(k string, _ []byte) error { file = k; return nil }); err != nil {
			return err
		}
		return work.Enqueue(tx, retention.Queue, work.LaneBulk, "f:"+file, e.now(), nil)
	}); err != nil {
		t.Fatal(err)
	}
	lease, err := work.Acquire(e.st, retention.LeaseName, "legacy-shared-worker", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var legacy *work.Item
	if err := e.st.View(func(tx *store.Tx) error {
		var err error
		legacy, err = work.Get(tx, retention.Queue, "f:"+file)
		return err
	}); err != nil || legacy == nil {
		t.Fatal(err)
	}
	if err := e.ret.Handle(ctx, lease, *legacy); err != nil {
		t.Fatal(err)
	}
	if err := e.st.View(func(tx *store.Tx) error {
		if tx.GetRaw("shared_catalog_files", file) == nil {
			t.Fatal("no-garbage legacy job removed live file")
		}
		job, err := work.Get(tx, retention.Queue, "f:"+file)
		if job != nil {
			t.Fatal("legacy job did not complete")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Update(func(tx *store.Tx) error { _, err := tx.ExpireRaw(id, "retirement after legacy completion"); return err }); err != nil {
		t.Fatal(err)
	}
	e.reopen()
	e.run()
	if err := e.st.View(func(tx *store.Tx) error {
		if tx.GetRaw("shared_catalog_files", file) != nil {
			t.Fatal("restart lost real retirement work")
		}
		job, err := work.Get(tx, retention.SharedQueue, "f:"+file)
		if job != nil {
			t.Fatal("new collection job remained")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
