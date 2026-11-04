package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/seal"
)

const stateLockFile = ".sentry-platform.lock"

// DirectoryReservation excludes another cooperating process from this local
// state directory. It is distinct from the database's catalog-owner fence.
// Keep the reservation through offline copy/cleanup; an attached Store owns
// an additional reference until Close has drained its operations.
type DirectoryReservation struct {
	mu                           sync.Mutex
	dir                          string
	file                         *os.File
	reserved, attached, released bool
	err                          error
}

func ReserveStateDirectory(dir string) (*DirectoryReservation, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := seal.CheckPrivateDir(dir); err != nil {
		return nil, err
	}
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	canonical, err = filepath.Abs(canonical)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(canonical, stateLockFile)
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("state directory lock: %w", err)
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() != 0 {
		file.Close()
		return nil, errors.New("state directory lock must be an empty private regular file")
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("%w: state directory %s is already owned by a live process", catalog.ErrLocked, canonical)
		}
		return nil, fmt.Errorf("state directory lock: %w", err)
	}
	return &DirectoryReservation{dir: canonical, file: file, reserved: true}, nil
}
func (d *DirectoryReservation) releaseLocked() error {
	if d.reserved || d.attached || d.released {
		return d.err
	}
	d.released = true
	d.err = errors.Join(syscall.Flock(int(d.file.Fd()), syscall.LOCK_UN), d.file.Close())
	return d.err
}

// Close releases the caller's reservation. It never unlocks an attached
// Store. The lock file stays in place; unlinking it could create two owners.
func (d *DirectoryReservation) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reserved = false
	return d.releaseLocked()
}
func (d *DirectoryReservation) attach(dir string) (func() error, error) {
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	canonical, err = filepath.Abs(canonical)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.released || !d.reserved || d.attached || canonical != d.dir {
		return nil, errors.New("state directory reservation is unavailable or belongs to another directory")
	}
	d.attached = true
	var once sync.Once
	var result error
	return func() error {
		once.Do(func() { d.mu.Lock(); defer d.mu.Unlock(); d.attached = false; result = d.releaseLocked() })
		return result
	}, nil
}

// BeginOperation retains local state-directory ownership for a component that
// writes outside individual Store calls (for example a background archive worker
// or an online backup). Always release it when the component exits. Release is
// idempotent. Never call Store.Close while holding this reference in the same
// goroutine: Close deliberately waits for all accepted operations.
func (s *Store) BeginOperation() (func(), error) { return s.operation() }

// operation prevents Close from releasing filesystem ownership while an
// accepted operation can still mutate state. Nested operations fail promptly
// once closing begins; they never wait behind Close while holding a parent.
func (s *Store) operation() (func(), error) {
	s.lifeMu.Lock()
	if s.closing {
		s.lifeMu.Unlock()
		return nil, ErrStoreClosed
	}
	s.activeOps++
	s.lifeMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.lifeMu.Lock()
			s.activeOps--
			if s.activeOps == 0 {
				s.lifeCond.Broadcast()
			}
			s.lifeMu.Unlock()
		})
	}, nil
}
