package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Blob leases (docs/e03-custody-contract.md section 7). A blob file is in
// flight from the moment its staging file is created until the catalog
// row that adopts it commits or the upload fails, and read while a reader
// holds it open. Runtime collection and retention never remove a blob that
// is in flight or being read; they postpone it instead.
type blobLeases struct {
	mu       sync.Mutex
	inflight map[string]int
	readers  map[string]int
	// snapshots counts backups establishing their snapshot (Snapshot):
	// meanwhile no blob file is removed.
	snapshots int
}

func (l *blobLeases) hold(m *map[string]int, id string) func() {
	l.mu.Lock()
	if *m == nil {
		*m = map[string]int{}
	}
	(*m)[id]++
	l.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			if (*m)[id]--; (*m)[id] <= 0 {
				delete(*m, id)
			}
			l.mu.Unlock()
		})
	}
}

func (l *blobLeases) inFlight(id string) func() { return l.hold(&l.inflight, id) }
func (l *blobLeases) reading(id string) func()  { return l.hold(&l.readers, id) }

// busy reports whether a blob is in flight or being read.
func (l *blobLeases) busy(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inflight[id] > 0 || l.readers[id] > 0
}

// snapshot holds back every blob file removal until release.
func (l *blobLeases) snapshot() func() {
	l.mu.Lock()
	l.snapshots++
	l.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			l.snapshots--
			l.mu.Unlock()
		})
	}
}

// removable reports whether blob id's file may be removed now: it is not
// in flight or being read, and no backup is establishing its snapshot.
// Every removal of a blob file a catalog row named checks it after the
// transaction that ended the row's need for it committed.
func (l *blobLeases) removable(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.snapshots == 0 && l.inflight[id] == 0 && l.readers[id] == 0
}

// Readers returns how many readers hold blob id open.
func (s *Store) Readers(id string) int {
	s.leases.mu.Lock()
	defer s.leases.mu.Unlock()
	return s.leases.readers[id]
}

// CollectReport counts what CollectOrphans removed or kept.
type CollectReport struct {
	RemovedStaging int `json:"removed_staging_files"`
	RemovedOrphans int `json:"removed_orphan_blobs"`
	SkippedBusy    int `json:"skipped_busy"`
}

// CollectOrphans removes, from this catalog's own blob directory, staging
// files and unreferenced blob files older than minAge that are neither in
// flight nor being read. A blob file is unreferenced when no catalog blob
// row names it (it was never acknowledged to a producer), or its row says
// its local copy was evicted or expired (a removal postponed past the
// transaction that recorded it). Open performs the same recovery before
// serving; this is the running form.
func (s *Store) CollectOrphans(minAge time.Duration) (CollectReport, error) {
	finish, opErr := s.operation()
	if opErr != nil {
		return CollectReport{}, opErr
	}
	defer finish()
	var rep CollectReport
	cutoff := s.clock().Add(-minAge)
	old := func(info os.FileInfo) bool { return info.ModTime().Before(cutoff) }
	staging := filepath.Join(s.dir, "blobs", "staging")
	entries, err := os.ReadDir(staging)
	if err != nil {
		return rep, err
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !old(info) {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".tmp")
		if s.leases.busy(id) {
			rep.SkippedBusy++
			continue
		}
		if os.Remove(filepath.Join(staging, e.Name())) == nil {
			rep.RemovedStaging++
		}
	}
	shards, err := os.ReadDir(filepath.Join(s.dir, "blobs"))
	if err != nil {
		return rep, err
	}
	for _, shard := range shards {
		if !shard.IsDir() || shard.Name() == "staging" {
			continue
		}
		dir := filepath.Join(s.dir, "blobs", shard.Name())
		files, err := os.ReadDir(dir)
		if err != nil {
			return rep, err
		}
		var candidates []string
		for _, f := range files {
			info, err := f.Info()
			if err != nil || !old(info) || !strings.HasSuffix(f.Name(), ".ssb") {
				continue
			}
			id := strings.TrimSuffix(f.Name(), ".ssb")
			// Upload ownership starts before file creation and ends after catalog
			// adoption. Check it before taking the metadata snapshot: a later
			// check alone could use stale "unreferenced" information after adoption.
			// Blob IDs are never reactivated/reused in this owned directory.
			if !s.leases.removable(id) {
				rep.SkippedBusy++
				continue
			}
			candidates = append(candidates, id)
		}
		if len(candidates) == 0 {
			continue
		}
		var orphans []string
		if err := s.View(func(tx *Tx) error {
			orphans = orphans[:0]
			for _, id := range candidates {
				var m blobMeta
				if found, err := tx.Get(bucketBlobs, id, &m); err != nil {
					return err
				} else if !found || m.State == "evicted" || m.State == "expired" {
					if tx.GetRaw(bucketSharedFiles, id) == nil {
						orphans = append(orphans, id)
					}
				}
			}
			return nil
		}); err != nil {
			return rep, err
		}
		for i, id := range orphans {
			ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
			err := s.withPayloadCollection(ctx, func() error {
				if !s.leases.removable(id) {
					rep.SkippedBusy++
					return nil
				}
				if err := s.sharedIndexes.drop(id); err != nil {
					return err
				}
				if os.Remove(filepath.Join(dir, id+".ssb")) == nil {
					rep.RemovedOrphans++
				}
				return nil
			})
			cancel()
			if errors.Is(err, errPayloadScopeBusy) || errors.Is(err, context.DeadlineExceeded) {
				// One bounded attempt, not a timeout per file under a long read.
				rep.SkippedBusy += len(orphans) - i
				return rep, nil
			}
			if err != nil {
				return rep, err
			}
		}
	}
	return rep, nil
}
