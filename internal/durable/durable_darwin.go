package durable

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// barrier pushes every file to the drive with fsync(2), then flushes the
// drive's cache once with F_FULLFSYNC (os.File.Sync) on the last file.
func barrier(files []*os.File) error {
	var errs []error
	for _, f := range files[:len(files)-1] {
		if err := unix.Fsync(int(f.Fd())); err != nil {
			errs = append(errs, err)
		}
	}
	errs = append(errs, files[len(files)-1].Sync())
	return errors.Join(errs...)
}

// push moves every file's data to the drive with fsync(2), without the
// drive-cache flush.
func push(files []*os.File) error {
	var errs []error
	for _, f := range files {
		if err := unix.Fsync(int(f.Fd())); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
