//go:build linux

package boltcat

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.etcd.io/bbolt"
)

func mappingFlags(t *testing.T, db *bbolt.DB) string {
	t.Helper()
	var flags string
	if err := db.View(func(tx *bbolt.Tx) error {
		base := fmt.Sprintf("%x-", db.Info().Data)
		input, err := os.Open("/proc/self/smaps")
		if err != nil {
			return err
		}
		defer input.Close()
		rows := bufio.NewScanner(input)
		found := false
		for rows.Scan() {
			line := rows.Text()
			if strings.HasPrefix(line, base) {
				found = true
			}
			if found && strings.HasPrefix(line, "VmFlags:") {
				flags = line
				return nil
			}
		}
		return fmt.Errorf("mapping flags unavailable: %v", rows.Err())
	}); err != nil {
		t.Fatal(err)
	}
	return flags
}

func TestBackupReadAheadTargetsOnlyTheReadOnlyMapping(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixture.db")
	writer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if writer.AdviseBackupReadAhead() || !strings.Contains(mappingFlags(t, writer.db), " rr ") {
		writer.Close()
		t.Fatal("writable mapping changed")
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	ordinary, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ordinary.Close()
	reader, err := OpenBackupReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if !strings.Contains(mappingFlags(t, ordinary.db), " rr ") || strings.Contains(mappingFlags(t, reader.db), " rr ") {
		t.Fatal("expected random for ordinary map and normal advice only for the backup reader")
	}
}

func TestBackupReadAheadRejectsUnsafeMappingRange(t *testing.T) {
	valid := "1000-9000 r--s 00000000 08:03 65 /snapshot"
	if !matchingMapping(valid, 0x1000, 0x8000) {
		t.Fatal("exact read-only mapping refused")
	}
	for _, row := range []string{
		"1000-9000 r--p 00000000 08:03 65 /snapshot",
		"1000-9000 r--s 00000001 08:03 65 /snapshot",
		"1000-9000 r--s 00000000 00:00 0",
		"1000-0fff r--s 00000000 08:03 65 /snapshot",
		"1000-9000 rw-s 00000000 08:03 65 /snapshot",
		"2000-9000 r--s 00000000 08:03 65 /snapshot",
	} {
		if matchingMapping(row, 0x1000, 0x8000) {
			t.Fatal("unsafe mapping accepted", row)
		}
	}
	if matchingMapping(valid, 0x1000, 0x8001) || matchingMapping(valid, 0x1000, 0) {
		t.Fatal("out-of-range or empty extent accepted")
	}
}
