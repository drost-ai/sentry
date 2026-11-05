package objstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/durable"
)

func includesPath(paths []string, want string) bool {
	for _, p := range paths {
		if p == want {
			return true
		}
	}
	return false
}
func putDurability(t *testing.T, l *Local, key string) (Version, error) {
	t.Helper()
	b := []byte("complete immutable synthetic evidence")
	h := sha256.Sum256(b)
	return l.PutIfAbsent(context.Background(), key, bytes.NewReader(b), int64(len(b)), base64.StdEncoding.EncodeToString(h[:]))
}
func TestLocalInitializationRequiresOwnerAndAncestorBarriers(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "a", "b", "archive")
	fault := errors.New("test: initialization barrier failed")
	ownerSynced := false
	fail := true
	calls := 0
	barriers := localBarriers{files: func(fs []*os.File) error {
		for _, f := range fs {
			if filepath.Base(f.Name()) == "OWNER.json" {
				ownerSynced = true
			}
		}
		return durable.SyncFiles(fs)
	}, dirs: func(ds []string) error {
		calls++
		if !ownerSynced {
			t.Fatal("directory publication preceded owner durability")
		}
		for _, p := range []string{base, filepath.Join(base, "a"), filepath.Join(base, "a", "b"), root, filepath.Join(root, "objects"), filepath.Join(root, "uploads"), filepath.Join(root, "tmp")} {
			canonical, err := filepath.EvalSymlinks(p)
			if err != nil {
				t.Fatal(err)
			}
			if !includesPath(ds, canonical) {
				t.Fatalf("ancestor entry not covered: %s", p)
			}
		}
		if fail {
			return fault
		}
		return durable.SyncDirs(ds)
	}}
	for i := 0; i < 2; i++ {
		if got, err := openLocal(root, "test", RoleWriter, barriers); !errors.Is(err, fault) || got != nil {
			t.Fatal("failed ancestor barrier acknowledged", got, err)
		}
	}
	fail = false
	if _, err := openLocal(root, "test", RoleWriter, barriers); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatal("retry trusted existence without resynchronizing", calls)
	}
}
func TestLocalInitializationDoesNotSkipOwnerSync(t *testing.T) {
	fault := errors.New("test: owner sync failed")
	root := filepath.Join(t.TempDir(), "archive")
	barriers := localBarriers{files: func([]*os.File) error { return fault }}
	for i := 0; i < 2; i++ {
		if l, err := openLocal(root, "test", RoleWriter, barriers); !errors.Is(err, fault) || l != nil {
			t.Fatal("owner barrier failure hidden", l, err)
		}
	}
	if _, err := OpenLocal(root, "test", RoleWriter); err != nil {
		t.Fatal("completed owner retry failed", err)
	}
}
func TestNewObjectDirectoryIsDurableBeforePublication(t *testing.T) {
	l, err := OpenLocal(t.TempDir(), "test", RoleWriter)
	if err != nil {
		t.Fatal(err)
	}
	fault := errors.New("test: objects-parent sync failed")
	l.barriers.dirs = func(ds []string) error {
		if includesPath(ds, filepath.Join(l.root, "objects")) {
			return fault
		}
		return durable.SyncDirs(ds)
	}
	for i := 0; i < 2; i++ {
		if v, err := putDurability(t, l, "new-key"); !errors.Is(err, fault) || v.VersionID != "" {
			t.Fatal("new directory link was not required", v, err)
		}
	}
	entries, err := os.ReadDir(l.keyDir("new-key"))
	if err != nil || len(entries) != 0 {
		t.Fatal("publication started before parent durability", entries, err)
	}
	l.barriers = localBarriers{}
	if _, err := putDurability(t, l, "new-key"); err != nil {
		t.Fatal(err)
	}
}
func TestRecoveryCannotExposeUnconfirmedVersion(t *testing.T) {
	l, err := OpenLocal(t.TempDir(), "test", RoleWriter)
	if err != nil {
		t.Fatal(err)
	}
	key := "pending"
	fault := errors.New("test: rename directory sync failed")
	l.barriers.dirs = func(ds []string) error {
		if includesPath(ds, filepath.Join(l.root, "tmp")) {
			return fault
		}
		return durable.SyncDirs(ds)
	}
	if v, err := putDurability(t, l, key); !errors.Is(err, fault) || v.VersionID != "" {
		t.Fatal("unconfirmed version acknowledged", v, err)
	}
	vs, err := l.versions(key)
	if err != nil || len(vs) != 1 {
		t.Fatal("visible recovery candidate missing", vs, err)
	}
	id := vs[0].VersionID
	if v, err := l.Head(context.Background(), key, id); !errors.Is(err, fault) || v.VersionID != "" {
		t.Fatal("Head exposed unconfirmed publication", v, err)
	}
	if v, err := l.ListVersions(context.Background(), key); !errors.Is(err, fault) || v != nil {
		t.Fatal("list exposed unconfirmed publication", v, err)
	}
	if body, err := l.GetRange(context.Background(), key, id, 0, 1); !errors.Is(err, fault) || body != nil {
		t.Fatal("range exposed unconfirmed publication", err)
	}
	calls := 0
	l.barriers.dirs = func(ds []string) error {
		calls++
		if !includesPath(ds, l.keyDir(key)) || !includesPath(ds, filepath.Join(l.root, "objects")) || !includesPath(ds, filepath.Join(l.root, "tmp")) {
			t.Fatal("recovery omitted a publication link", ds)
		}
		return durable.SyncDirs(ds)
	}
	if _, err := l.Head(context.Background(), key, id); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		body, err := l.GetRange(context.Background(), key, id, 0, 1)
		if err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(body); err != nil || len(b) != 1 {
			t.Fatal(err)
		}
		body.Close()
	}
	if calls != 1 {
		t.Fatal("confirmed immutable range reads repeat barriers", calls)
	}
}
func TestFailedUnpublishedMetadataIsRolledBack(t *testing.T) {
	l, err := OpenLocal(t.TempDir(), "test", RoleWriter)
	if err != nil {
		t.Fatal(err)
	}
	fault := errors.New("test: metadata file sync failed")
	l.barriers.files = func(fs []*os.File) error {
		for _, f := range fs {
			if strings.HasSuffix(f.Name(), ".meta.tmp") {
				return fault
			}
		}
		return durable.SyncFiles(fs)
	}
	if _, err := putDurability(t, l, "key"); !errors.Is(err, fault) {
		t.Fatal(err)
	}
	for _, dir := range []string{l.keyDir("key"), filepath.Join(l.root, "tmp")} {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 0 {
			t.Fatal("unpublished artifacts survived rollback", dir, entries, err)
		}
	}
	l.barriers = localBarriers{}
	if _, err := putDurability(t, l, "key"); err != nil {
		t.Fatal("clean retry could not publish", err)
	}
}
func TestIncompleteArtifactsAreNotConfirmedAbsence(t *testing.T) {
	l, err := OpenLocal(t.TempDir(), "test", RoleWriter)
	if err != nil {
		t.Fatal(err)
	}
	dir := l.keyDir("orphan")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "00000001-unknown.data"), []byte("unknown bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Head(context.Background(), "orphan", ""); !errors.Is(err, ErrIncomplete) {
		t.Fatal("orphan was reported absent", err)
	}
	if _, err := putDurability(t, l, "orphan"); !errors.Is(err, ErrIncomplete) {
		t.Fatal("new publication adopted incomplete history", err)
	}
}
func TestAbsentVersionRequiresDirectoryBarrier(t *testing.T) {
	l, err := OpenLocal(t.TempDir(), "test", RoleWriter)
	if err != nil {
		t.Fatal(err)
	}
	fault := errors.New("test: absence sync failed")
	l.barriers.dirs = func([]string) error { return fault }
	if _, err := l.Head(context.Background(), "absent", ""); !errors.Is(err, fault) {
		t.Fatal("unconfirmed absence accepted", err)
	}
	if _, err := l.ListVersions(context.Background(), "absent"); !errors.Is(err, fault) {
		t.Fatal("unconfirmed empty listing accepted", err)
	}
	l.barriers = localBarriers{}
	if _, err := l.Head(context.Background(), "absent", ""); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}
func TestChangedMetadataCannotReuseDurabilityConfirmation(t *testing.T) {
	w, _, v, _ := deletionFixture(t)
	if _, err := w.Head(context.Background(), v.Key, v.VersionID); err != nil {
		t.Fatal(err)
	}
	fault := errors.New("test: changed metadata sync failed")
	w.barriers.dirs = func([]string) error { return fault }
	if err := w.Lock(v.Key, v.VersionID, time.Now().Add(time.Hour)); !errors.Is(err, fault) {
		t.Fatal(err)
	}
	if _, err := w.Head(context.Background(), v.Key, v.VersionID); !errors.Is(err, fault) {
		t.Fatal("old confirmation covered changed metadata", err)
	}
}

func TestMultipartDirectoryFailuresAreNotAcknowledged(t *testing.T) {
	l, err := OpenLocal(t.TempDir(), "test", RoleWriter)
	if err != nil {
		t.Fatal(err)
	}
	fault := errors.New("test: upload directory barrier failed")
	l.barriers.dirs = func(ds []string) error {
		if includesPath(ds, filepath.Join(l.root, "uploads")) {
			return fault
		}
		return durable.SyncDirs(ds)
	}
	if id, err := l.CreateUpload(context.Background(), "key"); !errors.Is(err, fault) || id != "" {
		t.Fatal("upload parent barrier omitted", id, err)
	}
	l.barriers = localBarriers{}
	id, err := l.CreateUpload(context.Background(), "key")
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("complete synthetic part")
	sum := sha256.Sum256(body)
	checksum := base64.StdEncoding.EncodeToString(sum[:])
	l.barriers.dirs = func(ds []string) error {
		if includesPath(ds, l.uploadDir(id)) {
			return fault
		}
		return durable.SyncDirs(ds)
	}
	if part, err := l.UploadPart(context.Background(), "key", id, 1, bytes.NewReader(body), int64(len(body)), checksum); !errors.Is(err, fault) || part.Number != 0 {
		t.Fatal("part directory barrier omitted", part, err)
	}
	if parts, err := l.ListParts(context.Background(), "key", id); !errors.Is(err, fault) || parts != nil {
		t.Fatal("recovery listing bypassed barrier", parts, err)
	}
	l.barriers = localBarriers{}
	parts, err := l.ListParts(context.Background(), "key", id)
	if err != nil || len(parts) != 1 {
		t.Fatal("part recovery failed", parts, err)
	}
	if _, err := l.CompleteUpload(context.Background(), "key", id, parts); err != nil {
		t.Fatal(err)
	}
}
func TestMetadataFileFailureDoesNotWedgeMultipartRetry(t *testing.T) {
	l, err := OpenLocal(t.TempDir(), "test", RoleWriter)
	if err != nil {
		t.Fatal(err)
	}
	id, err := l.CreateUpload(context.Background(), "key")
	if err != nil {
		t.Fatal(err)
	}
	b := []byte("retryable part")
	sum := sha256.Sum256(b)
	checksum := base64.StdEncoding.EncodeToString(sum[:])
	fault := errors.New("test: part metadata sync failed")
	l.barriers.files = func(fs []*os.File) error {
		for _, f := range fs {
			if strings.HasSuffix(f.Name(), ".meta.tmp") {
				return fault
			}
		}
		return durable.SyncFiles(fs)
	}
	if _, err := l.UploadPart(context.Background(), "key", id, 1, bytes.NewReader(b), int64(len(b)), checksum); !errors.Is(err, fault) {
		t.Fatal(err)
	}
	l.barriers = localBarriers{}
	if _, err := l.UploadPart(context.Background(), "key", id, 1, bytes.NewReader(b), int64(len(b)), checksum); err != nil {
		t.Fatal("failed metadata temp blocked retry", err)
	}
}
