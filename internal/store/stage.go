package store

import (
	"crypto/subtle"
	"errors"
	"os"
	"path/filepath"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/durable"
	"github.com/drost-ai/sentry/internal/seal"
)

// InlineBlob is one small body delivered inside a producer batch.
type InlineBlob struct {
	Epoch  string
	Seq    uint64
	Part   string
	SHA256 string
	Data   []byte
}

// StageResult is one inline blob's outcome.
type StageResult struct {
	Receipt contract.BlobReceipt
	Err     error
}

// StageBlobs stages many small bodies together with the same guarantees as
// StageBlob: each body is sealed into its own file bound to its identity
// and part and its digest checked; then all files are made durable
// together (internal/durable), renamed into place, their directories made
// durable, and their staging rows committed in one group-committed
// transaction. A body rejected with a contract error (digest mismatch,
// identity conflict, unregistered epoch) is reported alone; any other
// failure fails the call and stages nothing it reports.
func (s *Store) StageBlobs(b ProducerBinding, blobs []InlineBlob) ([]StageResult, error) {
	results := make([]StageResult, len(blobs))
	type work struct {
		i                 int
		evidenceID, mac   string
		blobID, tmp, path string
		f                 *os.File
		size              int64
		release           func()
	}
	var todo []*work
	cleanup := func() {
		for _, w := range todo {
			if w.f != nil {
				w.f.Close()
			}
			os.Remove(w.tmp)
			w.release()
		}
	}
	for i, in := range blobs {
		if !contract.ValidPart(in.Part) || !shaRE.MatchString(in.SHA256) {
			results[i].Err = contract.Errorf(contract.ErrInvalidRequest, "inline blob needs a known part and a 64-hex SHA-256")
			continue
		}
		identity, err := s.identity(b, in.Epoch, in.Seq)
		if err != nil {
			results[i].Err = err
			continue
		}
		evidenceID := identity.EvidenceID()
		mac := s.MAC([]byte("blob-sha"), []byte(in.SHA256))
		if receipt, done, err := s.existingBlob(b, in.Epoch, evidenceID, in.Part, in.SHA256, mac); done || err != nil {
			results[i] = StageResult{Receipt: receipt, Err: err}
			continue
		}
		w := &work{i: i, evidenceID: evidenceID, mac: mac, blobID: contract.NewID("bl")}
		w.release = s.leases.inFlight(w.blobID)
		w.tmp = filepath.Join(s.dir, "blobs", "staging", w.blobID+".tmp")
		w.path = s.blobPath(w.blobID)
		f, err := os.OpenFile(w.tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			w.release()
			cleanup()
			return nil, err
		}
		w.f = f
		todo = append(todo, w)
		sw, err := seal.NewWriter(f, s.key, blobContext(evidenceID, in.Part))
		if err == nil {
			_, err = sw.Write(in.Data)
		}
		if err == nil {
			err = sw.Close()
		}
		if err != nil {
			cleanup()
			return nil, err
		}
		if subtle.ConstantTimeCompare([]byte(sw.Digest()), []byte(in.SHA256)) != 1 {
			results[i].Err = contract.Errorf(contract.ErrInvalidRequest, "inline blob bytes do not match its SHA-256").WithDetail("reason", "digest_mismatch")
			f.Close()
			w.f = nil
			os.Remove(w.tmp)
			w.release()
			todo = todo[:len(todo)-1]
			continue
		}
		w.size = sw.Size()
	}
	if len(todo) == 0 {
		return results, nil
	}
	files := make([]*os.File, len(todo))
	for i, w := range todo {
		files[i] = w.f
	}
	if err := durable.SyncFiles(files); err != nil {
		cleanup()
		return nil, err
	}
	var dirs []string
	for _, w := range todo {
		w.f.Close()
		w.f = nil
		if err := os.MkdirAll(filepath.Dir(w.path), 0o700); err != nil {
			cleanup()
			return nil, err
		}
		if err := os.Rename(w.tmp, w.path); err != nil {
			cleanup()
			return nil, err
		}
		w.tmp = w.path // cleanup now removes the placed file
		dirs = append(dirs, filepath.Dir(w.path))
	}
	if err := durable.SyncDirs(dirs); err != nil {
		cleanup()
		return nil, err
	}
	raced := make([]*contract.BlobReceipt, len(todo))
	rowErr := make([]error, len(todo))
	err := s.UpdateGrouped(func(tx *Tx) error {
		for j, w := range todo {
			raced[j], rowErr[j] = nil, nil
			sp := tx.Savepoint()
			r, err := tx.stageRow(w.evidenceID, blobs[w.i].Part, blobs[w.i].SHA256, w.mac, w.blobID, w.size)
			if err != nil {
				var apiErr *contract.APIError
				if !errors.As(err, &apiErr) || tx.err != nil {
					return err
				}
				tx.RollbackTo(sp)
				rowErr[j] = err
				continue
			}
			raced[j] = r
		}
		return nil
	})
	if err != nil {
		cleanup()
		return nil, err
	}
	for j, w := range todo {
		in := blobs[w.i]
		switch {
		case rowErr[j] != nil:
			results[w.i].Err = rowErr[j]
			os.Remove(w.path)
		case raced[j] != nil:
			results[w.i].Receipt = *raced[j]
			os.Remove(w.path)
		default:
			results[w.i].Receipt = contract.BlobReceipt{BlobID: w.blobID, Part: in.Part, SHA256: in.SHA256, Size: w.size}
		}
		w.release()
	}
	return results, nil
}
