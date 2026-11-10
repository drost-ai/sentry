package objstore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/durable"
)

func TestVersionMetadataSharesOnlyItsFinalDirectoryBarrier(t *testing.T) {
	l, err := OpenLocal(t.TempDir(), "test", RoleWriter)
	if err != nil {
		t.Fatal(err)
	}
	const key = "version-with-combined-final-barrier"
	var files []string
	var dirs [][]string
	l.barriers.files = func(fs []*os.File) error {
		for _, f := range fs {
			files = append(files, filepath.Base(f.Name()))
		}
		return durable.SyncFiles(fs)
	}
	l.barriers.dirs = func(ds []string) error {
		dirs = append(dirs, append([]string(nil), ds...))
		switch len(dirs) {
		case 1:
			// The parent-entry fence is deliberately retained before any
			// immutable version bytes or visible metadata are installed.
			entries, err := os.ReadDir(l.keyDir(key))
			if err != nil || len(entries) != 0 || len(files) != 0 || !includesPath(ds, filepath.Join(l.root, "objects")) {
				t.Fatal("parent durability no longer precedes publication", entries, files, ds, err)
			}
		case 2:
			if len(files) != 2 || !strings.HasSuffix(files[1], ".meta.tmp") || !includesPath(ds, l.keyDir(key)) || !includesPath(ds, filepath.Join(l.root, "tmp")) {
				t.Fatal("final barrier omitted a pushed file or namespace", files, ds)
			}
			entries, err := os.ReadDir(l.keyDir(key))
			if err != nil || len(entries) != 2 {
				t.Fatal("final barrier preceded the data and metadata renames", entries, err)
			}
		default:
			t.Fatal("metadata added a separate redundant directory barrier", dirs)
		}
		return durable.SyncDirs(ds)
	}
	v, err := putDurability(t, l, key)
	if err != nil || v.VersionID == "" || len(dirs) != 2 || len(files) != 2 {
		t.Fatal("successful immutable version missed its complete durability protocol", v, dirs, files, err)
	}
}
