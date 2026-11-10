package archive

import (
	"errors"
	"io"
	"os"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/durable"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

// Called after a current owned terminal snapshot, outside the writer. Segment
// IDs are immutable; terminal scratch can never become a live payload again.
// Even an already absent file needs the directory barrier before work completes.
func (a *Archiver) removeTerminalStaging(id string) error {
	if a.cfg.StagingDir == "" { // In-memory test archivers have no staging scope.
		return nil
	}
	if !contract.ValidID("sg", id) {
		return store.ErrIntegrity
	}
	if err := os.Remove(a.stagingPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return durable.SyncDirs([]string{a.cfg.StagingDir})
}

// Older executables could leave terminal files after completing their work.
// Reconcile only canonical regular files with an existing terminal catalog
// identity. Directory reads and each repair transaction are bounded to64 entries;
// unknown files and symlinks are retained, never inferred safe from absence.
func (a *Archiver) recoverTerminalStaging() (int, error) {
	if a.cfg.StagingDir == "" {
		return 0, nil
	}
	dir, err := os.Open(a.cfg.StagingDir)
	if err != nil {
		return 0, err
	}
	defer dir.Close()
	n := 0
	for {
		entries, readErr := dir.ReadDir(64)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return n, readErr
		}
		var ids []string
		for _, entry := range entries {
			id, ok := strings.CutSuffix(entry.Name(), ".dsa")
			if ok && contract.ValidID("sg", id) && entry.Type().IsRegular() {
				ids = append(ids, id)
			}
		}
		added := 0
		if len(ids) > 0 {
			if err := a.summaryUpdate(func(tx *store.Tx) error {
				added = 0
				for _, id := range ids {
					seg, err := GetSegment(tx, id)
					if err != nil {
						return err
					}
					if seg == nil || seg.ID != id || seg.State != StateCommitted && seg.State != StateConflict {
						continue
					}
					if item, err := work.Get(tx, QueueSegments, id); err != nil {
						return err
					} else if item != nil {
						continue
					}
					if err := tx.PutRaw(bucketActive, id, nil); err != nil {
						return err
					}
					if err := work.Enqueue(tx, QueueSegments, work.LaneBulk, id, a.st.Now(), nil); err != nil {
						return err
					}
					added++
				}
				return nil
			}); err != nil {
				return n, err
			}
			n += added
		}
		if errors.Is(readErr, io.EOF) {
			return n, nil
		}
	}
}
