package objstore

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestLocalLockRetriesInterrupt(t *testing.T) {
	calls := 0
	err := lockFile(11, func(fd, operation int) error {
		calls++
		if fd != 11 || operation != syscall.LOCK_EX {
			t.Fatalf("unexpected flock arguments: %d, %d", fd, operation)
		}
		if calls == 1 {
			return syscall.EINTR
		}
		return syscall.EIO
	})
	if calls != 2 || !errors.Is(err, syscall.EIO) {
		t.Fatalf("flock calls=%d, err=%v", calls, err)
	}
}

func TestLocalMutationLockFailurePreservesReaderState(t *testing.T) {
	writer, deleter, existing, _ := deletionFixture(t)
	ctx := context.Background()
	body := []byte("new object")
	upload, err := writer.CreateUpload(ctx, "multipart")
	if err != nil {
		t.Fatal(err)
	}
	part, err := writer.UploadPart(ctx, "multipart", upload, 1, bytes.NewReader(body), int64(len(body)), Checksum(body))
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an unavailable lock file in the disposable archive.
	path := filepath.Join(writer.root, "lock")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	_, putErr := writer.PutIfAbsent(ctx, "absent", bytes.NewReader(body), int64(len(body)), Checksum(body))
	_, completeErr := writer.CompleteUpload(ctx, "multipart", upload, []Part{part})
	for operation, err := range map[string]error{
		"put": putErr, "complete": completeErr,
		"delete":         deleter.DeleteVersion(ctx, existing.Key, existing.VersionID),
		"retention lock": writer.Lock(existing.Key, existing.VersionID, time.Now().Add(time.Hour)),
	} {
		if !errors.Is(err, ErrLocalLock) {
			t.Errorf("%s: expected pre-mutation lock error, got %v", operation, err)
		}
	}
	reader, err := OpenLocal(writer.root, "test", RoleReader)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"absent", "multipart"} {
		if _, err := reader.Head(ctx, key, ""); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s unexpectedly visible: %v", key, err)
		}
	}
	if got, err := reader.Head(ctx, existing.Key, ""); err != nil || got != existing {
		t.Fatalf("previous version changed: %+v, %v", got, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.PutIfAbsent(ctx, "absent", bytes.NewReader(body), int64(len(body)), Checksum(body)); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.CompleteUpload(ctx, "multipart", upload, []Part{part}); err != nil {
		t.Fatal(err)
	}
	if err := deleter.DeleteVersion(ctx, existing.Key, existing.VersionID); err != nil {
		t.Fatal(err)
	}
}

func TestLocalMutationLockAcrossProcesses(t *testing.T) {
	if root := os.Getenv("SENTRY_LOCAL_LOCK_TEST_ROOT"); root != "" {
		ctx := context.Background()
		store, err := OpenLocal(root, "test", Role(os.Getenv("SENTRY_LOCAL_LOCK_TEST_ROLE")))
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(filepath.Join(root, "lock"))
		if err != nil {
			t.Fatal(err)
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		f.Close()
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			t.Fatalf("another process should own the lock: %v", err)
		}
		fmt.Println("ready")
		switch store.role {
		case RoleWriter:
			body := []byte("child")
			_, err := store.PutIfAbsent(ctx, "shared", bytes.NewReader(body), int64(len(body)), Checksum(body))
			if !errors.Is(err, ErrExists) {
				t.Fatalf("expected conditional conflict, got %v", err)
			}
		case RoleDeleter:
			if err := store.DeleteVersion(ctx, "shared", os.Getenv("SENTRY_LOCAL_LOCK_TEST_VERSION")); err != nil {
				t.Fatal(err)
			}
		}
		return
	}

	root := t.TempDir()
	writer, err := OpenLocal(root, "test", RoleWriter)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	child := func(role Role, version string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLocalMutationLockAcrossProcesses$")
		cmd.Env = append(os.Environ(), "SENTRY_LOCAL_LOCK_TEST_ROOT="+root,
			"SENTRY_LOCAL_LOCK_TEST_ROLE="+string(role), "SENTRY_LOCAL_LOCK_TEST_VERSION="+version)
		return cmd
	}
	writeWhileContended := func(role Role, exactVersion string) string {
		t.Helper()
		unlock, err := writer.lock()
		if err != nil {
			t.Fatal(err)
		}
		cmd := child(role, exactVersion)
		var childOutput bytes.Buffer
		cmd.Stderr = &childOutput
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			unlock()
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			unlock()
			t.Fatal(err)
		}
		lines := bufio.NewScanner(stdout)
		if !lines.Scan() || lines.Text() != "ready" {
			unlock()
			_ = cmd.Wait()
			t.Fatalf("%s process missed contention: %s", role, childOutput.String())
		}
		m, err := writer.writeVersion("shared", localVersionInput{parts: []localBodyPart{{reader: bytes.NewBufferString("parent"), size: int64(len("parent"))}}})
		unlock()
		var output []string
		for lines.Scan() {
			output = append(output, lines.Text())
		}
		if childErr := cmd.Wait(); childErr != nil {
			t.Fatalf("%s process: %v\n%v\n%s", role, childErr, output, childOutput.String())
		}
		if err != nil {
			t.Fatal(err)
		}
		return m.VersionID
	}
	first := writeWhileContended(RoleWriter, "")
	second := writeWhileContended(RoleDeleter, first)
	reader, err := OpenLocal(root, "test", RoleReader)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reader.Head(ctx, "shared", ""); err != nil || got.VersionID != second {
		t.Fatalf("exact deletion failed to preserve new version: %+v, %v", got, err)
	}
	if _, err := reader.Head(ctx, "shared", first); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted version remains: %v", err)
	}
}
