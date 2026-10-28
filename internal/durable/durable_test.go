package durable

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSyncFilesAndDirs(t *testing.T) {
	dir := t.TempDir()
	var files []*os.File
	for i := 0; i < 64; i++ {
		f, err := os.Create(filepath.Join(dir, fmt.Sprintf("f%d", i)))
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString("durable")
		files = append(files, f)
	}
	start := time.Now()
	if err := SyncFiles(files); err != nil {
		t.Fatal(err)
	}
	t.Logf("64 files synced in %s", time.Since(start))
	for _, f := range files {
		f.Close()
	}
	if err := SyncDirs([]string{dir, dir, filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("a missing directory was not reported")
	}
	if err := SyncDirs([]string{dir}); err != nil {
		t.Fatal(err)
	}
	// A closed file is an error, not a silent success.
	if err := SyncFiles(files[:2]); err == nil {
		t.Fatal("syncing closed files succeeded")
	}
}

// Push then rename then SyncDirs: the files and their new names are
// durable once SyncDirs returns (one device flush on macOS).
func TestPushThenSyncDirs(t *testing.T) {
	dir := t.TempDir()
	staging, final := filepath.Join(dir, "staging"), filepath.Join(dir, "final")
	os.Mkdir(staging, 0o700)
	os.Mkdir(final, 0o700)
	var files []*os.File
	for i := 0; i < 16; i++ {
		f, err := os.Create(filepath.Join(staging, fmt.Sprintf("f%d", i)))
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString("pushed")
		files = append(files, f)
	}
	if err := Push(files); err != nil {
		t.Fatal(err)
	}
	for i, f := range files {
		f.Close()
		if err := os.Rename(f.Name(), filepath.Join(final, fmt.Sprintf("f%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := SyncDirs([]string{final, staging}); err != nil {
		t.Fatal(err)
	}
	// A closed file cannot be pushed.
	if err := Push(files[:1]); err == nil {
		t.Fatal("pushing a closed file succeeded")
	}
}
