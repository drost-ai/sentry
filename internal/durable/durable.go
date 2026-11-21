// Package durable makes sets of files and directories durable together.
//
// Every caller of SyncFiles and SyncDirs gets the guarantee of a full sync
// of each file and directory before the call returns: its data and
// metadata are on stable storage, not in a volatile cache.
//
// How that is reached depends on the operating system:
//
//   - On macOS, fsync(2) only moves data to the drive, whose cache is
//     volatile; F_FULLFSYNC (what os.File.Sync uses) also asks the drive to
//     flush that cache, and the flush covers everything the drive holds. A
//     set is therefore made durable with fsync(2) on each member followed
//     by one F_FULLFSYNC, instead of one full drive flush per member.
//   - Elsewhere (Linux), each member gets its own fsync, issued
//     concurrently (bounded) so the file system can combine them.
//
// The batch form is an optimization of the number of device flushes, not a
// weaker promise: no member is reported durable before the final flush
// returned.
package durable

import (
	"errors"
	"os"
	"runtime"
	"sync"
)

// Concurrency bounds concurrent syncs on systems that sync each member.
const Concurrency = 32

// SyncFiles makes every file durable. Files stay open.
func SyncFiles(files []*os.File) error {
	if len(files) == 0 {
		return nil
	}
	if runtime.GOOS == "darwin" {
		return barrier(files)
	}
	return parallel(files)
}

// Push is the first half of making files and the directory entries that
// name them durable with one device flush: it moves each file's data to
// the drive (fsync(2) on macOS; a full sync of each file elsewhere), and the
// SyncDirs call that follows the renames completes it (on macOS its final
// F_FULLFSYNC flushes the drive cache, which holds the pushed data too).
// The files are durable only when that SyncDirs returns; nothing may refer
// to them before.
func Push(files []*os.File) error {
	if runtime.GOOS == "darwin" {
		return push(files)
	}
	return parallel(files)
}

// SyncDirs makes directory entries (creations, renames) durable.
func SyncDirs(dirs []string) error {
	return SyncFilesAndDirs(nil, dirs)
}

// SyncFilesAndDirs makes file contents and already-published directory
// entries durable before returning. The caller retains its file handles.
// Files and directories participate in the same synchronization phase.
func SyncFilesAndDirs(files []*os.File, dirs []string) error {
	seen := map[string]bool{}
	var opened []*os.File
	var errs []error
	for _, d := range dirs {
		if seen[d] {
			continue
		}
		seen[d] = true
		f, err := os.Open(d)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		opened = append(opened, f)
	}
	errs = append(errs, SyncFiles(append(files, opened...)))
	for _, f := range opened {
		f.Close()
	}
	return errors.Join(errs...)
}

func parallel(files []*os.File) error {
	errs := make([]error, len(files))
	sem := make(chan struct{}, Concurrency)
	var wg sync.WaitGroup
	for i, f := range files {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			errs[i] = f.Sync()
			<-sem
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}
