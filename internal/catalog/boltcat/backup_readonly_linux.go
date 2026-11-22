//go:build linux

package boltcat

import (
	"bufio"
	"os"
	"strconv"
	"strings"

	"go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

// AdviseBackupReadAhead restores normal kernel read-ahead for a full
// verification pass over an already opened, read-only portable backup.
// It reports whether the hint was applied to the pinned mapping.
func (b *Backend) AdviseBackupReadAhead() bool {
	db := b.db
	if !db.IsReadOnly() {
		return false
	}
	applied := false
	// The view holds bbolt's mmap read lock through the syscall. Size is
	// the committed database prefix, not the entire reserved mmap extent.
	_ = db.View(func(tx *bbolt.Tx) error {
		length := tx.Size()
		if length <= 0 || uint64(uintptr(length)) != uint64(length) {
			return nil
		}
		base := db.Info().Data
		if !isReadOnlyFileMapping(base, uint64(length)) {
			return nil
		}
		// Info exposes the actual mapped address. Do not construct a Go
		// slice over it or apply file-descriptor advice to another mapping.
		_, _, errno := unix.Syscall(unix.SYS_MADVISE, base, uintptr(length), unix.MADV_NORMAL)
		applied = errno == 0
		return nil
	})
	return applied
}

func isReadOnlyFileMapping(base uintptr, length uint64) bool {
	if base == 0 || length == 0 {
		return false
	}
	maps, err := os.Open("/proc/self/maps")
	if err != nil {
		return false
	}
	defer maps.Close()
	rows := bufio.NewScanner(maps)
	for rows.Scan() {
		if matchingMapping(rows.Text(), uint64(base), length) {
			return true
		}
	}
	return false
}

func matchingMapping(row string, base, length uint64) bool {
	fields := strings.Fields(row)
	if len(fields) < 5 || fields[1] != "r--s" || fields[2] != "00000000" {
		return false
	}
	lo, hi, ok := strings.Cut(fields[0], "-")
	start, loErr := strconv.ParseUint(lo, 16, 64)
	end, hiErr := strconv.ParseUint(hi, 16, 64)
	inode, inodeErr := strconv.ParseUint(fields[4], 10, 64)
	return ok && loErr == nil && hiErr == nil && inodeErr == nil && inode > 0 &&
		start == base && end > start && length > 0 && length <= end-start
}
