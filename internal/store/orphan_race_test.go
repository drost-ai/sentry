package store

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

type orphanSnapshotPause struct {
	catalog.Backend
	once     sync.Once
	observed chan struct{}
	resume   chan struct{}
}
type orphanReadTx struct {
	catalog.Tx
	missing *bool
}

func (t orphanReadTx) Get(bucket string, key []byte) ([]byte, error) {
	v, err := t.Tx.Get(bucket, key)
	if err == nil && bucket == bucketBlobs && v == nil {
		*t.missing = true
	}
	return v, err
}
func (b *orphanSnapshotPause) View(ctx context.Context, fn func(catalog.Tx) error) error {
	missing := false
	err := b.Backend.View(ctx, func(tx catalog.Tx) error { return fn(orphanReadTx{tx, &missing}) })
	if err == nil && missing {
		b.once.Do(func() { close(b.observed); <-b.resume })
	}
	return err
}

func TestOrphanCollectionDoesNotDeleteAConcurrentlyAdoptedBlob(t *testing.T) {
	e := newEnv(t)
	renamed := make(chan struct{})
	resumeStage := make(chan struct{})
	s := e.open(t, &Faults{AfterBlobRename: func() error { close(renamed); <-resumeStage; return nil }})
	real := s.db
	pause := &orphanSnapshotPause{Backend: real, observed: make(chan struct{}), resume: make(chan struct{})}
	s.db = pause
	defer func() { s.db = real; s.Close() }()
	epoch := contract.NewEpoch()
	if _, err := s.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	body := []byte("durable body must survive orphan collection")
	record := makeRecord(epoch, 1, "/adoption-race", nil, body, nil)
	type stagedResult struct {
		receipt contract.RecordReceipt
		err     error
	}
	staged := make(chan stagedResult, 1)
	go func() {
		_, err := s.StageBlob(binding, epoch, 1, contract.PartRequestBody, digest(body), bytes.NewReader(body))
		var receipt contract.RecordReceipt
		if err == nil {
			receipt, err = s.CommitRecord(binding, record, project)
		}
		staged <- stagedResult{receipt, err}
	}()
	select {
	case <-renamed:
	case <-time.After(10 * time.Second):
		t.Fatal("stage did not reach its durable file")
	}
	type collected struct {
		report CollectReport
		err    error
	}
	collector := make(chan collected, 1)
	go func() { report, err := s.CollectOrphans(0); collector <- collected{report, err} }()
	var result collected
	var committed stagedResult
	select {
	case <-pause.observed:
		// The old collector used a snapshot saying "not referenced", then
		// allowed that fact to go stale before checking the upload lease.
		close(resumeStage)
		committed = <-staged
		close(pause.resume)
		result = <-collector
	case result = <-collector:
		// A correct collector notices the active upload before taking the
		// metadata snapshot and postpones this candidate.
		close(resumeStage)
		committed = <-staged
		close(pause.resume)
	case <-time.After(10 * time.Second):
		close(resumeStage)
		close(pause.resume)
		t.Fatal("collector did not reach a decision")
	}
	if result.err != nil || committed.err != nil {
		t.Fatalf("stage/collection: %v %v", committed.err, result.err)
	}
	if result.report.RemovedOrphans != 0 {
		t.Errorf("collector deleted a newly durable body: %+v", result.report)
	}
	if err := s.VerifyRecord(committed.receipt.EvidenceID); err != nil {
		t.Fatalf("acknowledged evidence lost its body: %v", err)
	}
}
