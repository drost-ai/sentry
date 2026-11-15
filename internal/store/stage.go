package store

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/drost-ai/sentry/internal/catalog"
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

// stageConcurrency bounds the files StageBlobs creates, writes and renames
// at once: each costs several file-system metadata operations, so a batch
// of small bodies handled one after another waits on every one of them in
// turn.
const stageConcurrency = 16

// eachBounded runs fn(0..n-1) with at most stageConcurrency at once.
func eachBounded(n int, fn func(i int)) {
	sem := make(chan struct{}, stageConcurrency)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i)
		}(i)
	}
	wg.Wait()
}

// CatalogBodyMax is the largest body StageBlobs stores in the catalog
// instead of a file. A file costs several file-system metadata operations
// (create, write, rename, directory sync) whose latency, under a sustained
// stream of small bodies, dominates delivery; a catalog value is written
// and made durable by the staging transaction itself. Larger bodies stay
// files, so the catalog does not grow by large values.
const CatalogBodyMax = 16 << 10

// StageBlobs stages many small bodies together with the same guarantees as
// StageBlob: each body is sealed (SSB1, bound to its identity and part)
// and its digest checked. Bodies up to CatalogBodyMax are stored sealed in
// the catalog by the staging transaction. Larger ones are written to files
// (concurrently, bounded); the files and, after their renames, their
// directory entries are made durable with one device flush
// (internal/durable) before the transaction. Staging rows commit in one
// group-committed transaction; no row refers to bytes that are not durable
// when it commits. A body rejected with a contract error (digest
// mismatch, identity conflict, unregistered epoch) is reported alone; any
// other failure fails the call and stages nothing it reports.
func (s *Store) StageBlobs(b ProducerBinding, blobs []InlineBlob) ([]StageResult, error) {
	finish, opErr := s.operation()
	if opErr != nil {
		return nil, opErr
	}
	defer finish()
	results := make([]StageResult, len(blobs))
	type work struct {
		i                 int
		evidenceID, mac   string
		blobID, tmp, path string
		f                 *os.File
		size              int64
		release           func()
		err               error // a failure other than a digest mismatch
		mismatch          bool
		newShard          bool
		shared            *preparedSharedSlot
		sealed            []byte // the catalog-stored bytes (nil: a file)
	}
	var todo []*work
	cleanup := func() {
		for _, w := range todo {
			if w.f != nil {
				w.f.Close()
			}
			if w.tmp != "" {
				os.Remove(w.tmp)
			}
			w.release()
		}
	}
	// Which blobs are already staged or committed is read for the whole
	// batch in one read transaction, its rows together (KS-19 Q-01: on
	// PostgreSQL a transaction and three round trips per blob otherwise).
	type check struct {
		evidenceID, mac string
		receipt         contract.BlobReceipt
		done            bool
		err             error
	}
	checks := make([]check, len(blobs))
	var epochs, staged, recs []string
	for i, in := range blobs {
		if !contract.ValidPart(in.Part) || !shaRE.MatchString(in.SHA256) {
			checks[i].err = contract.Errorf(contract.ErrInvalidRequest, "inline blob needs a known part and a 64-hex SHA-256")
			continue
		}
		identity, err := s.identity(b, in.Epoch, in.Seq)
		if err != nil {
			checks[i].err = err
			continue
		}
		checks[i].evidenceID, checks[i].mac = identity.EvidenceID(), s.MAC([]byte("blob-sha"), []byte(in.SHA256))
		if k := epochKey(b, in.Epoch); !slices.Contains(epochs, k) {
			epochs = append(epochs, k)
		}
		staged, recs = append(staged, stagedKey(checks[i].evidenceID, in.Part)), append(recs, checks[i].evidenceID)
	}
	initialErrs := make([]error, len(checks))
	for i := range checks {
		initialErrs[i] = checks[i].err
	}
	if err := s.View(func(tx *Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		for i := range checks {
			checks[i].receipt, checks[i].done, checks[i].err = contract.BlobReceipt{}, false, initialErrs[i]
		}
		tx.Prefetch(bucketEpochs, epochs)
		tx.Prefetch(bucketStaged, staged)
		tx.Prefetch(bucketRecords, recs)
		for i, in := range blobs {
			if c := &checks[i]; c.err == nil {
				c.receipt, c.done, c.err = tx.existingBlob(b, in.Epoch, c.evidenceID, in.Part, in.SHA256, c.mac)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	for i, in := range blobs {
		c := checks[i]
		if c.done || c.err != nil {
			results[i] = StageResult{Receipt: c.receipt, Err: c.err}
			continue
		}
		evidenceID, mac := c.evidenceID, c.mac
		w := &work{i: i, evidenceID: evidenceID, mac: mac, blobID: contract.NewID("bl")}
		w.release = s.leases.inFlight(w.blobID)
		if len(in.Data) > CatalogBodyMax {
			w.tmp = filepath.Join(s.dir, "blobs", "staging", w.blobID+".tmp")
			w.path = s.blobPath(w.blobID)
		}
		todo = append(todo, w)
	}
	if len(todo) == 0 {
		return results, nil
	}
	eachBounded(len(todo), func(j int) {
		w, in := todo[j], blobs[todo[j].i]
		var out io.Writer
		var buf *bytes.Buffer
		if w.tmp == "" {
			buf = bytes.NewBuffer(make([]byte, 0, len(in.Data)+256))
			out = buf
		} else {
			f, err := os.OpenFile(w.tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				w.err = err
				return
			}
			w.f, out = f, f
		}
		sw, err := seal.NewWriter(out, s.key, blobContext(w.evidenceID, in.Part))
		if err == nil {
			_, err = sw.Write(in.Data)
		}
		if err == nil {
			err = sw.Close()
		}
		if err != nil {
			w.err = err
			return
		}
		if subtle.ConstantTimeCompare([]byte(sw.Digest()), []byte(in.SHA256)) != 1 {
			w.mismatch = true
			return
		}
		w.size = sw.Size()
		if buf != nil {
			w.sealed = buf.Bytes()
		}
	})
	kept := todo[:0]
	var failed error
	for _, w := range todo {
		switch {
		case w.err != nil:
			failed = errors.Join(failed, w.err)
			kept = append(kept, w)
		case w.mismatch:
			results[w.i].Err = contract.Errorf(contract.ErrInvalidRequest, "inline blob bytes do not match its SHA-256").WithDetail("reason", "digest_mismatch")
			if w.f != nil {
				w.f.Close()
				os.Remove(w.tmp)
			}
			w.release()
		default:
			kept = append(kept, w)
		}
	}
	todo = kept
	if failed != nil {
		cleanup()
		return nil, failed
	}
	if len(todo) == 0 {
		return results, nil
	}
	var onDisk []*work
	var files []*os.File
	for _, w := range todo {
		if w.f != nil {
			onDisk = append(onDisk, w)
			files = append(files, w.f)
		}
	}
	if len(onDisk) > 0 {
		// One device flush covers the files and their directory entries:
		// the data is pushed to the drive now, the renames follow, and
		// SyncDirs below flushes both; no row refers to a file before it
		// returns.
		if err := durable.Push(files); err != nil {
			cleanup()
			return nil, err
		}
		eachBounded(len(onDisk), func(j int) {
			w := onDisk[j]
			w.f.Close()
			w.f = nil
			created, err := placeBlob(w.tmp, w.path)
			w.newShard = created
			if err != nil {
				w.err = err
				return
			}
			w.tmp = w.path // cleanup now removes the placed file
		})
		var dirs []string
		for _, w := range onDisk {
			failed = errors.Join(failed, w.err)
			dirs = append(dirs, filepath.Dir(w.path))
			if w.newShard {
				dirs = append(dirs, filepath.Dir(filepath.Dir(w.path)))
			}
		}
		if failed != nil {
			cleanup()
			return nil, failed
		}
		if err := durable.SyncDirs(dirs); err != nil {
			cleanup()
			return nil, err
		}
	}
	if s.sharedPayloads {
		var files []*preparedSharedFile
		defer func() {
			for _, file := range files {
				file.release()
			}
		}()
		for start := 0; start < len(todo); {
			var values []sharedCipherMember
			var aliases []string
			var positions []int
			size := 0
			for start < len(todo) {
				w := todo[start]
				if w.sealed == nil {
					start++
					continue
				}
				if len(values) > 0 && (len(values) == maxSharedMembers || len(w.sealed) > maxSharedBytes-size) {
					break
				}
				values = append(values, sharedCipherMember{w.evidenceID, w.sealed})
				aliases = append(aliases, "blob-"+w.blobID)
				positions = append(positions, start)
				size += len(w.sealed)
				start++
			}
			if len(values) == 0 {
				continue
			}
			file, err := s.prepareSharedFileNamed(b.Target, "blob", values, aliases)
			if err != nil {
				cleanup()
				return nil, err
			}
			files = append(files, file)
			for i, pos := range positions {
				todo[pos].shared = &preparedSharedSlot{file, i}
			}
		}
	}
	raced := make([]*contract.BlobReceipt, len(todo))
	rowErr := make([]error, len(todo))
	err := s.UpdateGroupedLane(catalog.LaneIngest, func(tx *Tx) error {
		// The staged rows and committed records stageRow checks, read
		// together (KS-19 Q-01: one backend round trip each inside the
		// catalog's single writer on PostgreSQL).
		staged, recs := make([]string, len(todo)), make([]string, len(todo))
		for j, w := range todo {
			staged[j], recs[j] = stagedKey(w.evidenceID, blobs[w.i].Part), w.evidenceID
		}
		tx.Prefetch(bucketStaged, staged)
		tx.Prefetch(bucketRecords, recs)
		for j, w := range todo {
			raced[j], rowErr[j] = nil, nil
			sp := tx.Savepoint()
			r, err := tx.stageRow(w.evidenceID, blobs[w.i].Part, blobs[w.i].SHA256, w.mac, w.blobID, w.size, w.sealed != nil && w.shared == nil)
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
			if r == nil && w.shared != nil {
				if err := tx.putSharedBlob(w.blobID, b.Target, w.shared); err != nil {
					return err
				}
			} else if r == nil && w.sealed != nil {
				if err := tx.PutLegacyRaw(bucketBodies, w.blobID, w.sealed); err != nil {
					return err
				}
			}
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
			if w.path != "" {
				os.Remove(w.path)
			}
		case raced[j] != nil:
			results[w.i].Receipt = *raced[j]
			if w.path != "" {
				os.Remove(w.path)
			}
		default:
			results[w.i].Receipt = contract.BlobReceipt{BlobID: w.blobID, Part: in.Part, SHA256: in.SHA256, Size: w.size}
		}
		w.release()
	}
	return results, nil
}

// placeBlob renames a durable staging file into its shard directory,
// creating the directory on first use; created says it did, so the caller
// makes the parent's new entry durable too.
func placeBlob(tmp, path string) (created bool, err error) {
	err = os.Rename(tmp, path)
	if errors.Is(err, os.ErrNotExist) {
		if _, serr := os.Stat(filepath.Dir(path)); errors.Is(serr, os.ErrNotExist) {
			if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return false, err
			}
			created = true
		}
		err = os.Rename(tmp, path)
	}
	return created, err
}
