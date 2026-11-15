package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/drost-ai/sentry/internal/archive/segment"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/durable"
)

// SharedFileWork schedules one resource, not one job per record. Register
// before ingestion; the hook runs atomically with publication or retirement.
func (s *Store) AddSharedFileWork(fn func(*Tx, string, bool) error) {
	s.sharedFileWork = append(s.sharedFileWork, fn)
}
func (t *Tx) wakeSharedFile(id string, created bool) error {
	if !created {
		var row sharedFileRow
		found, err := t.Get(bucketSharedFiles, id, &row)
		if err != nil {
			return err
		}
		if !found || row.Deleting || row.Revision == ^uint64(0) {
			return ErrIntegrity
		}
		row.Revision++
		if err := t.Put(bucketSharedFiles, id, row); err != nil {
			return err
		}
	}
	for _, fn := range t.s.sharedFileWork {
		if err := fn(t, id, created); err != nil {
			return err
		}
	}
	return nil
}

type SharedFileCollection struct {
	WaitingNative      bool
	NoGarbage          bool
	Revision           uint64
	FileID             string
	RelocatedMembers   int
	RemovedCipherBytes int64
}
type sharedMoveMember struct {
	immutableNative bool
	group           string
	key             string
	id              string
	old             sharedEnvelopeLocation
	digest          string
	target          string
	cipher          []byte
}

// CollectSharedFile copies live immutable members outside the writer, rechecks
// every current location in the publishing transaction, then retires only the
// exact old file. authorize must check the current worker and work snapshot.
// It does not authorize raw expiry: that decision already removed the reference.
func (s *Store) CollectSharedFile(ctx context.Context, id string, authorize func(*Tx) error) (done bool, report SharedFileCollection, err error) {
	if !contractSharedID(id) || authorize == nil {
		return false, report, ErrIntegrity
	}
	finish, err := s.operation()
	if err != nil {
		return false, report, err
	}
	defer finish()
	s.sharedCollectMu.Lock()
	defer s.sharedCollectMu.Unlock()
	if s.leases.busy(id) {
		return false, report, nil
	}
	var before sharedFileRow
	var members []sharedMoveMember
	var inspected []segment.Entry
	var missing bool
	err = s.View(func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		before, members, inspected, missing = sharedFileRow{}, members[:0], nil, false
		found, e := tx.Get(bucketSharedFiles, id, &before)
		if e != nil {
			return e
		}
		missing = !found
		if !found || before.Deleting {
			return nil
		}
		if before.File.ID != id {
			return ErrIntegrity
		}
		index, e := tx.sharedFileEntries(before.File)
		if e != nil {
			return e
		}
		inspected = index
		ids := make([]string, len(index))
		for i, v := range index {
			ids[i] = v.EvidenceID
		}
		tx.Prefetch(bucketRecords, ids)
		if before.File.Kind == "blob" {
			keys := make([]string, len(index))
			for i, v := range index {
				keys[i] = strings.TrimPrefix(v.Part, "blob-")
			}
			tx.Prefetch(bucketBlobs, keys)
		}
		for i, v := range index {
			m, e := tx.sharedCurrentOwner(before, v, i)
			if e != nil {
				return e
			}
			if m != nil {
				members = append(members, *m)
			}
		}
		if len(members) < before.File.Members {
			for _, m := range members {
				if m.immutableNative {
					return nil
				}
			}
			for i := range members {
				m := &members[i]
				value, e := tx.readSharedEnvelope(before.File, m.old, m.target, m.id, m.digest)
				if e != nil {
					return e
				}
				m.cipher = value
			}
		}
		return nil
	})
	if err != nil {
		return false, report, err
	}
	if missing {
		if _, e := os.Stat(s.blobPath(id)); errors.Is(e, os.ErrNotExist) {
			return true, report, nil
		} else if e != nil {
			return false, report, e
		}
		return false, report, fmt.Errorf("%w: cleanup work has an unrecorded file", ErrIntegrity)
	}
	if !before.Deleting && len(members) == before.File.Members {
		return true, SharedFileCollection{FileID: id, NoGarbage: true, Revision: before.Revision}, nil
	}
	// Native admission values are immutable under their custody certificate.
	// Do not relocate surviving native bases. Once their finite raw horizons
	// end, a later resource pass can reclaim the whole file without rewrites.
	if !before.Deleting && len(members) < before.File.Members {
		wait := false
		for _, m := range members {
			if m.immutableNative {
				wait = true
			}
		}
		if wait {
			// Future durable group/file handoffs will wake this resource;
			// do not poll an immutable live member on the shared writer.
			indexed := true
			if err := s.View(func(tx *Tx) error {
				for _, m := range members {
					if m.immutableNative && tx.GetRaw(groupSharedFiles, m.group+"\x00"+id) == nil {
						indexed = false
					}
				}
				return tx.err
			}); err != nil {
				return false, report, err
			}
			return false, SharedFileCollection{FileID: id, Revision: before.Revision, WaitingNative: indexed}, nil
		}
	}
	var replacement *preparedSharedFile
	if !before.Deleting && len(members) > 0 {
		values := make([]sharedCipherMember, len(members))
		for i, m := range members {
			values[i] = sharedCipherMember{m.id, m.cipher}
		}
		aliases := make([]string, len(members))
		for i, m := range members {
			aliases[i] = m.old.Part
		}
		if before.File.Kind == "envelope" {
			aliases = nil
		}
		replacement, err = s.prepareSharedFileNamed(before.File.Target, before.File.Kind, values, aliases)
		if err != nil {
			return false, report, err
		}
		defer replacement.release()
	}
	if !before.Deleting {
		if s.faults != nil && s.faults.BeforeSharedRebind != nil {
			if e := s.faults.BeforeSharedRebind(); e != nil {
				return false, report, e
			}
		}
		err = s.UpdateLane(catalog.LaneRetention, func(tx *Tx) error {
			report = SharedFileCollection{FileID: id}
			if e := authorize(tx); e != nil {
				return e
			}
			if s.leases.busy(id) {
				return errPayloadScopeBusy
			}
			var current sharedFileRow
			found, e := tx.Get(bucketSharedFiles, id, &current)
			if e != nil {
				return e
			}
			if !found || current.Deleting || current != before {
				return errSharedFileChanged
			}
			ids, keys := make([]string, 0, len(members)), make([]string, 0, len(members))
			for _, m := range members {
				if m.key == "" {
					ids = append(ids, m.id)
				} else {
					keys = append(keys, m.key)
				}
			}
			tx.Prefetch(bucketRecords, ids)
			tx.Prefetch(bucketBlobs, keys)
			for i, m := range members {
				moved, e := tx.rebindSharedOwner(m, replacement, i)
				if e != nil {
					return e
				}
				if moved {
					report.RelocatedMembers++
				}
			}
			// No new member can be added after the preparation's upload pin ends:
			// the adopted bitmap is immutable, slots cannot be reactivated and the
			// current snapshot is checked again before physical deletion is authorized.
			index := inspected
			all := make([]string, len(index))
			for i, v := range index {
				all[i] = v.EvidenceID
			}
			tx.Prefetch(bucketRecords, all)
			if current.File.Kind == "blob" {
				keys := make([]string, len(index))
				for i, v := range index {
					keys[i] = strings.TrimPrefix(v.Part, "blob-")
				}
				tx.Prefetch(bucketBlobs, keys)
			}
			for i, v := range index {
				owner, e := tx.sharedCurrentOwner(current, v, i)
				if e != nil {
					return e
				}
				if owner != nil {
					return errSharedFileChanged
				}
			}
			current.Deleting = true
			if err := tx.sharedStats(0, 0, 1, report.RelocatedMembers, 0); err != nil {
				return err
			}
			return tx.Put(bucketSharedFiles, id, current)
		})
		if errors.Is(err, errPayloadScopeBusy) || errors.Is(err, errSharedFileChanged) {
			return false, SharedFileCollection{}, nil
		}
		if err != nil {
			return false, SharedFileCollection{}, err
		}
	}
	err = s.withPayloadCollection(ctx, func() error {
		if !s.leases.removable(id) {
			return errPayloadScopeBusy
		}
		if e := s.sharedIndexes.drop(id); e != nil {
			return e
		}
		if e := os.Remove(s.blobPath(id)); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
		if s.faults != nil && s.faults.AfterSharedUnlink != nil {
			if e := s.faults.AfterSharedUnlink(); e != nil {
				return e
			}
		}
		dir := filepath.Dir(s.blobPath(id))
		if _, e := os.Stat(dir); errors.Is(e, os.ErrNotExist) {
			return durable.SyncDirs([]string{filepath.Join(s.dir, "blobs")})
		} else if e != nil {
			return e
		}
		return durable.SyncDirs([]string{dir, filepath.Join(s.dir, "blobs")})
	})
	if errors.Is(err, errPayloadScopeBusy) || errors.Is(err, context.DeadlineExceeded) {
		return false, SharedFileCollection{}, nil
	}
	if err != nil {
		return false, SharedFileCollection{}, err
	}
	err = s.UpdateLane(catalog.LaneRetention, func(tx *Tx) error {
		if e := authorize(tx); e != nil {
			return e
		}
		var current sharedFileRow
		found, e := tx.Get(bucketSharedFiles, id, &current)
		if e != nil {
			return e
		}
		if !found {
			return nil
		}
		if !current.Deleting || current.File != before.File {
			return ErrIntegrity
		}
		if err := tx.sharedStats(0, 1, -1, 0, before.File.Size); err != nil {
			return err
		}
		return tx.Delete(bucketSharedFiles, id)
	})
	if err != nil {
		return false, SharedFileCollection{}, err
	}
	report.FileID = id
	report.RemovedCipherBytes = before.File.Size
	return true, report, nil
}

var errSharedFileChanged = errors.New("shared file changed; inspect current membership")

// sharedFileEntries authenticates the current file's immutable membership.
func (t *Tx) sharedFileEntries(f sharedFileFacts) ([]segment.Entry, error) {
	if !contractSharedID(f.ID) || f.Size <= 0 || f.Size > maxSharedBytes+(1<<20) {
		return nil, ErrIntegrity
	}
	opened, release, err := t.s.acquireSharedIndex(f)
	if err != nil {
		return nil, err
	}
	defer release()
	entries := opened.Entries()
	if len(entries) != f.Members {
		return nil, ErrIntegrity
	}
	return entries, nil
}
func contractSharedID(id string) bool { return contract.ValidID("bl", id) }

// SharedFileRevision is checked with queue completion, so a coalesced expiry
// hint that did not change the generic work item still cannot be consumed by
// an older no-garbage inspection.
func (t *Tx) SharedFileRevision(id string) (uint64, bool, error) {
	var row sharedFileRow
	found, err := t.Get(bucketSharedFiles, id, &row)
	return row.Revision, found, err
}
