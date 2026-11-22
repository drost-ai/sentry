//go:build !linux

package boltcat

import (
	"path/filepath"
	"testing"
)

func TestBackupReadAheadPreservesUnsupportedPlatform(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixture.db")
	writer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenBackupReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if !reader.db.IsReadOnly() || reader.AdviseBackupReadAhead() {
		t.Fatal("unexpected platform advice or writable backup read")
	}
}
