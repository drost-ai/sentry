package sizing

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"go.etcd.io/bbolt"
	"golang.org/x/sys/unix"

	"github.com/drost-ai/sentry/internal/seal"
)

const (
	storeName        = "sizing.db"
	batchSize        = 64
	storedHeaderSize = sha256.Size + 1
)

var planBucket = []byte("collection-plan")

type Collection struct {
	Inserted           uint64 `json:"inserted"`
	Replaced           uint64 `json:"replaced"`
	Duplicate          uint64 `json:"duplicate"`
	Stale              uint64 `json:"stale"`
	Conflicts          uint64 `json:"conflicts"`
	OutsideWindow      uint64 `json:"outside_window"`
	MissingDirectories uint64 `json:"missing_directories"`
}

type store struct {
	db   *bbolt.DB
	plan Plan
}

func openStore(ctx context.Context, dir string, p Plan, readOnly bool) (*store, error) {
	if !readOnly {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	if err := seal.CheckPrivateDir(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, storeName)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("sizing store must be a private regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) || readOnly {
		return nil, err
	}
	db, err := openSizingDB(ctx, path, readOnly)
	if err != nil {
		return nil, err
	}
	open := db.Update
	if readOnly {
		open = db.View
	}
	identity := planIdentity(p)
	if err := open(func(tx *bbolt.Tx) error {
		b := tx.Bucket(planBucket)
		if b == nil {
			first, _ := tx.Cursor().First()
			if readOnly || first != nil {
				return errors.New("not a sizing collection store")
			}
			bucket, err := tx.CreateBucket(planBucket)
			if err != nil {
				return err
			}
			if err := bucket.Put([]byte("identity"), []byte(identity)); err != nil {
				return err
			}
			for _, source := range p.Sources {
				if _, err := tx.CreateBucket(sourceBucket(source.ID)); err != nil {
					return err
				}
			}
			return nil
		}
		if string(b.Get([]byte("identity"))) != identity {
			return errors.New("sizing store belongs to another collection plan")
		}
		return nil
	}); err != nil {
		db.Close()
		return nil, err
	}
	return &store{db: db, plan: p}, nil
}

// Keep the existing two-second lock budget while making a waiting read
// interruptible. A collector uses its original exclusive open behavior.
func openSizingDB(ctx context.Context, path string, readOnly bool) (*bbolt.DB, error) {
	const lockBudget = 2 * time.Second
	if !readOnly {
		return bbolt.Open(path, 0600, &bbolt.Options{Timeout: lockBudget})
	}
	deadline := time.Now().Add(lockBudget)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		remain := time.Until(deadline)
		if remain <= 0 {
			return nil, bbolt.ErrTimeout
		}
		db, err := bbolt.Open(path, 0600, &bbolt.Options{Timeout: min(remain, 125*time.Millisecond), ReadOnly: true})
		if !errors.Is(err, bbolt.ErrTimeout) {
			return db, err
		}
	}
}

func sourceBucket(id string) []byte { return []byte("source:" + id) }

func minuteKey(minute int64) [8]byte {
	var key [8]byte
	binary.BigEndian.PutUint64(key[:], uint64(minute))
	return key
}

// Collect copies the current private rings into a bounded, plan-scoped
// store. Each batch commits independently; a later run resumes safely
// from any successful batch.
func Collect(ctx context.Context, dir string, p Plan, now time.Time) (Collection, error) {
	var counts Collection
	s, err := openStore(ctx, dir, p, false)
	if err != nil {
		return counts, err
	}
	defer s.db.Close()

	var compressed bytes.Buffer
	encoder, err := zlib.NewWriterLevel(&compressed, zlib.BestSpeed)
	if err != nil {
		return counts, err
	}
	for _, src := range p.Sources {
		if err := s.collectSource(ctx, src, now, &counts, encoder, &compressed); err != nil {
			return counts, fmt.Errorf("collect %s: %w", src.ID, err)
		}
	}
	return counts, nil
}

func (s *store) collectSource(ctx context.Context, src Input, now time.Time, counts *Collection,
	encoder *zlib.Writer, compressed *bytes.Buffer) error {
	dir, err := os.Open(src.Directory)
	if errors.Is(err, os.ErrNotExist) {
		counts.MissingDirectories++
		return nil
	}
	if err != nil {
		return errors.New("read observation directory")
	}
	defer dir.Close()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := dir.ReadDir(batchSize)
		if err != nil && len(entries) == 0 {
			// ReadDir returns EOF after the last group.
			if !errors.Is(err, io.EOF) {
				return errors.New("list observation directory")
			}
		}
		if len(entries) == 0 {
			return nil
		}
		batch := make([]snapshot, 0, len(entries))
		for _, entry := range entries {
			slot, ok := parseSlot(entry.Name())
			if !ok {
				continue
			}
			item, available, err := loadSnapshotAt(dir, entry.Name(), src, s.plan.Installation)
			if err != nil {
				return err
			}
			if !available {
				// A file can roll over or be replaced during a directory
				// copy. A later poll can still import its current slot.
				continue
			}
			h := item.header()
			if h.Minute/60%dayMinutes != int64(slot) {
				return errors.New("minute timestamp differs from its ring slot")
			}
			if h.Minute < s.plan.StartUnix || h.Minute >= planEnd(s.plan) {
				counts.OutsideWindow++
				continue
			}
			if h.Minute > now.Unix()/60*60 || !h.partial() && h.Minute+60 > now.Unix() {
				return errors.New("observation snapshot claims future coverage")
			}
			batch = append(batch, item)
		}
		if len(batch) == 0 {
			continue
		}
		var delta Collection
		err = s.db.Update(func(tx *bbolt.Tx) error {
			bucket := tx.Bucket(sourceBucket(src.ID))
			if bucket == nil {
				return errors.New("missing sizing source storage")
			}
			for _, item := range batch {
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := addSnapshot(bucket, item, &delta, encoder, compressed); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		counts.Inserted += delta.Inserted
		counts.Replaced += delta.Replaced
		counts.Duplicate += delta.Duplicate
		counts.Stale += delta.Stale
		counts.Conflicts += delta.Conflicts
	}
}

func parseSlot(name string) (int, bool) {
	if len(name) != len("minute-0000.json") || name[:7] != "minute-" || name[11:] != ".json" {
		return 0, false
	}
	n, err := strconv.Atoi(name[7:11])
	return n, err == nil && n >= 0 && n < dayMinutes && fmt.Sprintf("minute-%04d.json", n) == name
}

func loadSnapshotAt(dir *os.File, name string, src Input, installation string) (snapshot, bool, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return snapshot{}, false, nil
	}
	if err != nil {
		return snapshot{}, false, errors.New("open private aggregate minute")
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > maxInputBytes {
		return snapshot{}, false, errors.New("aggregate minute must be a bounded private regular file")
	}
	item, err := readSnapshot(f, src, installation)
	return item, true, err
}

func addSnapshot(bucket *bbolt.Bucket, item snapshot, result *Collection, encoder *zlib.Writer, compressed *bytes.Buffer) error {
	key := minuteKey(item.header().Minute)
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	if len(raw) > maxInputBytes {
		return errors.New("normalized snapshot exceeds the file bound")
	}
	digest := sha256.Sum256(raw)
	prior := bucket.Get(key[:])
	if prior != nil {
		if len(prior) <= storedHeaderSize {
			return errors.New("invalid stored sizing snapshot")
		}
		if prior[sha256.Size] != 0 {
			result.Conflicts++
			return nil
		}
		if bytes.Equal(digest[:], prior[:sha256.Size]) {
			result.Duplicate++
			return nil
		}
		old, err := storedSnapshot(prior)
		if err != nil {
			return err
		}
		switch {
		case item.header().Sessions < old.header().Sessions && old.extends(item):
			result.Stale++
			return nil
		case item.header().Sessions > old.header().Sessions && item.extends(old):
			result.Replaced++
		default:
			// Keep the last coherent snapshot and persist the ambiguity.
			// A reader must not use either side as qualified coverage.
			conflict := slices.Clone(prior)
			conflict[sha256.Size] = 1
			result.Conflicts++
			return bucket.Put(key[:], conflict)
		}
	} else {
		result.Inserted++
	}
	compressed.Reset()
	compressed.Write(digest[:])
	compressed.WriteByte(0)
	encoder.Reset(compressed)
	if _, err := encoder.Write(raw); err != nil {
		return err
	}
	if err := encoder.Close(); err != nil {
		return err
	}
	return bucket.Put(key[:], slices.Clone(compressed.Bytes()))
}

func storedSnapshot(data []byte) (snapshot, error) {
	var item snapshot
	if len(data) <= storedHeaderSize {
		return item, errors.New("invalid stored sizing snapshot")
	}
	reader, err := zlib.NewReader(bytes.NewReader(data[storedHeaderSize:]))
	if err != nil {
		return item, errors.New("invalid stored sizing encoding")
	}
	defer reader.Close()
	hash := sha256.New()
	if err := decodeBounded(io.TeeReader(reader, hash), maxInputBytes, &item); err != nil {
		return item, err
	}
	if (item.Gateway == nil) == (item.Sensor == nil) || !bytes.Equal(hash.Sum(nil), data[:sha256.Size]) {
		return item, errors.New("invalid stored sizing snapshot")
	}
	item.Conflict = data[sha256.Size] != 0
	return item, nil
}
