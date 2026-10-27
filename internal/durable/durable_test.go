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
