package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

func blobOf(t *testing.T, s *Store, evidenceID string) (string, bool) {
	t.Helper()
	var id string
	var inCatalog bool
	s.View(func(tx *Tx) error {
		var entry recordEntry
		tx.Get(bucketRecords, evidenceID, &entry)
		id = entry.Blobs[0].BlobID
		var m blobMeta
		tx.Get(bucketBlobs, id, &m)
		inCatalog = m.Catalog
		return nil
	})
	return id, inCatalog
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// E03-A32 (SC-12, SL-03): while a backup establishes its snapshot no blob
// file is removed, so a record that retention expires or the archive
// evicts after the snapshot began still has its file when the backup
// leases it. Postponed removals finish afterwards: retention retries its
// own, and orphan collection removes an evicted record's file.
func TestSnapshotPostponesBlobRemoval(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	expired := stageAndCommit(t, s, 1, bytes.Repeat([]byte("e"), CatalogBodyMax+1))
	evicted := stageAndCommit(t, s, 2, bytes.Repeat([]byte("v"), CatalogBodyMax+1))
	expiredBlob, _ := blobOf(t, s, expired.EvidenceID)
	evictedBlob, _ := blobOf(t, s, evicted.EvidenceID)

	// Inside a snapshot, a removal is postponed.
	var busy []string
	if err := s.Snapshot(context.Background(), func(tx *Tx, _ catalog.Tx, _ []string) error {
		var err error
		busy, err = s.RemoveBlobFiles([]string{expiredBlob})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(busy) != 1 || !exists(s.blobPath(expiredBlob)) {
		t.Fatalf("removal during a snapshot: busy=%v", busy)
	}

	// The transactions that end the files' need commit while a backup is
	// establishing its snapshot (the barrier Snapshot holds).
	release := s.leases.snapshot()
	var ids []string
	if err := s.Update(func(tx *Tx) error {
		var err error
		ids, err = tx.ExpireRaw(expired.EvidenceID, "test")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if busy, err := s.RemoveBlobFiles(ids); err != nil || len(busy) != 1 {
		t.Fatalf("retention removal under the barrier: %v %v", busy, err)
	}
	if err := s.EvictLocal(evicted.EvidenceID, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	for _, id := range []string{expiredBlob, evictedBlob} {
		os.Chtimes(s.blobPath(id), past, past)
	}
	if rep, err := s.CollectOrphans(time.Minute); err != nil || rep.RemovedOrphans != 0 || rep.SkippedBusy != 2 {
		t.Fatalf("collection under the barrier: %+v %v", rep, err)
	}
	if !exists(s.blobPath(expiredBlob)) || !exists(s.blobPath(evictedBlob)) {
		t.Fatal("a blob file was removed while a backup was establishing its snapshot")
	}
	release()

	if busy, err := s.RemoveBlobFiles(ids); err != nil || len(busy) != 0 || exists(s.blobPath(expiredBlob)) {
		t.Fatalf("retention removal after the barrier: %v %v", busy, err)
	}
	if rep, err := s.CollectOrphans(time.Minute); err != nil || rep.RemovedOrphans != 1 || exists(s.blobPath(evictedBlob)) {
		t.Fatalf("collection of the evicted record's file: %+v %v", rep, err)
	}
}

func TestBackupSnapshotUsesCallerContext(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	err := s.Snapshot(ctx, func(*Tx, catalog.Tx, []string) error {
		calls++
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatal("snapshot ignored cancellation or retried its callback", calls, err)
	}
	if err := s.Snapshot(t.Context(), func(*Tx, catalog.Tx, []string) error { return nil }); err != nil {
		t.Fatal("canceled snapshot did not release its collection protections", err)
	}
}

// E03-A32 (SC-12, SL-03): payload verification requires every committed
// blob row's sealed bytes, as files and in the catalog, and authenticates
// them with their size and keyed digest; evicted and expired payloads are
// not required.
func TestVerifyPayloads(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	big := []contract.RecordReceipt{
		stageAndCommit(t, s, 2, bytes.Repeat([]byte("a"), CatalogBodyMax+1)),
		stageAndCommit(t, s, 3, bytes.Repeat([]byte("b"), CatalogBodyMax+1)),
		stageAndCommit(t, s, 4, bytes.Repeat([]byte("c"), CatalogBodyMax+1)),
	}
	// Delivered inline, a small body is held in the catalog.
	body := []byte("catalog-held body")
	rec := makeRecord("seamepoch0000000aaaa", 5, "/inline", nil, body, nil)
	stageInline(t, s, rec, map[string][]byte{contract.PartRequestBody: body})
	small, err := s.CommitRecord(binding, rec, project)
	if err != nil {
		t.Fatal(err)
	}
	check := func() PayloadCheck {
		t.Helper()
		c, err := s.VerifyPayloads(context.Background(), s.db, s.BlobDir())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if c := check(); c.Required != 4 || c.Files != 3 || c.Catalog != 1 || c.Err() != nil {
		t.Fatalf("intact payloads %+v", c)
	}
	smallBlob, inCatalog := blobOf(t, s, small.EvidenceID)
	if !inCatalog {
		t.Fatal("the small body is not catalog-held")
	}
	corrupt, _ := blobOf(t, s, big[0].EvidenceID)
	missing, _ := blobOf(t, s, big[1].EvidenceID)
	var data []byte
	data, err = os.ReadFile(s.blobPath(corrupt))
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)/2] ^= 1
	os.WriteFile(s.blobPath(corrupt), data, 0o600)
	os.Rename(s.blobPath(missing), filepath.Join(t.TempDir(), "moved.ssb"))
	if err := s.Update(func(tx *Tx) error {
		sealed := append([]byte(nil), tx.GetRaw(bucketBodies, smallBlob)...)
		sealed[len(sealed)-1] ^= 1
		return tx.PutRaw(bucketBodies, smallBlob, sealed)
	}); err != nil {
		t.Fatal(err)
	}
	c := check()
	if c.Required != 4 || c.Files != 1 || c.Catalog != 0 || c.MissingCount != 1 || c.CorruptCount != 2 {
		t.Fatalf("damaged payloads %+v", c)
	}
	msg := c.Err().Error()
	for _, want := range []string{missing, corrupt, smallBlob, big[1].EvidenceID} {
		if !strings.Contains(msg, want) {
			t.Fatalf("report %q does not name %s", msg, want)
		}
	}
	// A payload no longer needed locally is not required.
	if err := s.EvictLocal(big[1].EvidenceID, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if c := check(); c.Required != 3 || c.MissingCount != 0 || c.CorruptCount != 2 {
		t.Fatalf("after eviction %+v", c)
	}
}
