//go:build linux

package keyinit

import (
	"errors"

	"golang.org/x/sys/unix"
)

func requireMemory(path string) error {
	var fs unix.Statfs_t
	if err := unix.Statfs(path, &fs); err != nil {
		return err
	}
	if fs.Type != unix.TMPFS_MAGIC {
		return errors.New("audit spool key destination must be a memory-backed volume")
	}
	return nil
}
