package store

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
)

func TestDirectoryReservationChild(t *testing.T) {
	dir := os.Getenv("SENTRY_DIRECTORY_LOCK_TEST")
	if dir == "" {
		t.Skip("subprocess helper")
	}
	lock, err := ReserveStateDirectory(dir)
	if os.Getenv("SENTRY_DIRECTORY_LOCK_FREE") == "1" {
		if err != nil {
			t.Fatal(err)
		}
		lock.Close()
		return
	}
	if lock != nil {
		lock.Close()
		t.Fatal("another process acquired the owned directory")
	}
	if !errors.Is(err, catalog.ErrLocked) {
		t.Fatalf("expected directory ownership refusal: %v", err)
	}
}

func TestStateDirectoryIsExclusiveBeforeBackendOwnership(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	var called atomic.Bool
	_, err := Open(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, CatalogFactory: func() (catalog.Backend, error) {
		called.Store(true)
		return nil, errors.New("must not acquire database ownership")
	}})
	if !errors.Is(err, catalog.ErrLocked) || called.Load() {
		s.Close()
		t.Fatalf("directory lock did not precede backend factory: called=%v err=%v", called.Load(), err)
	}
	child := func(free bool) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestDirectoryReservationChild$", "-test.count=1", "-test.timeout=15s")
		cmd.Env = append(os.Environ(), "SENTRY_DIRECTORY_LOCK_TEST="+e.dir)
		if free {
			cmd.Env = append(cmd.Env, "SENTRY_DIRECTORY_LOCK_FREE=1")
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("directory-lock subprocess: %v %s", err, out)
		}
	}
	child(false)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal("repeated close", err)
	}
	child(true)
	if _, err := os.Stat(filepath.Join(e.dir, stateLockFile)); err != nil {
		t.Fatal("persistent lock file was removed", err)
	}
}

func TestReservationProtectsOfflineCleanupAfterStoreClose(t *testing.T) {
	e := newEnv(t)
	reserve, err := ReserveStateDirectory(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, DirectoryReservation: reserve})
	if err != nil {
		reserve.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if other, err := ReserveStateDirectory(e.dir); !errors.Is(err, catalog.ErrLocked) {
		if other != nil {
			other.Close()
		}
		t.Fatalf("offline cleanup reservation was released: %v", err)
	}
	reserve.Close()
	other, err := ReserveStateDirectory(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	other.Close()
}

func TestCloseDrainsFilesystemWorkBeforeReleasingOwnership(t *testing.T) {
	e := newEnv(t)
	paused := make(chan struct{})
	resume := make(chan struct{})
	s := e.open(t, &Faults{AfterBlobRename: func() error { close(paused); <-resume; return nil }})
	epoch := contract.NewEpoch()
	if _, err := s.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	body := []byte("pending upload")
	staged := make(chan error, 1)
	go func() {
		_, err := s.StageBlob(binding, epoch, 1, contract.PartRequestBody, digest(body), bytes.NewReader(body))
		staged <- err
	}()
	<-paused
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.lifeMu.Lock()
		closing := s.closing
		s.lifeMu.Unlock()
		if closing {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := s.CollectOrphans(0); !errors.Is(err, ErrStoreClosed) {
		close(resume)
		t.Fatalf("closing store accepted filesystem work: %v", err)
	}
	if other, err := ReserveStateDirectory(e.dir); !errors.Is(err, catalog.ErrLocked) {
		if other != nil {
			other.Close()
		}
		close(resume)
		t.Fatalf("ownership released during upload cleanup: %v", err)
	}
	close(resume)
	if err := <-staged; !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("upload should retry after closing: %v", err)
	}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if _, err := s.CollectOrphans(0); !errors.Is(err, ErrStoreClosed) {
		t.Fatalf("closed store accepted filesystem work: %v", err)
	}
	lock, err := ReserveStateDirectory(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	lock.Close()
}

func TestDirectoryReservationRejectsSymlinkLock(t *testing.T) {
	e := newEnv(t)
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(e.dir, stateLockFile)); err != nil {
		t.Fatal(err)
	}
	if lock, err := ReserveStateDirectory(e.dir); err == nil {
		lock.Close()
		t.Fatal("symlink lock accepted")
	}
	data, err := os.ReadFile(other)
	if err != nil || string(data) != "unchanged" {
		t.Fatal("foreign lock target changed")
	}
}
