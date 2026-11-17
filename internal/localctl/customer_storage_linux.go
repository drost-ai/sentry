package localctl

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func measureStorageFilesystem(p string) (string, StorageFilesystem, error) {
	if !filepath.IsAbs(p) {
		return "", StorageFilesystem{}, fmt.Errorf("storage path must be absolute")
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", StorageFilesystem{}, err
	}
	var info unix.Stat_t
	if err := unix.Stat(resolved, &info); err != nil {
		return "", StorageFilesystem{}, err
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(resolved, &fs); err != nil {
		return "", StorageFilesystem{}, err
	}
	if info.Mode&unix.S_IFMT != unix.S_IFDIR || fs.Bsize <= 0 {
		return "", StorageFilesystem{}, fmt.Errorf("storage path is not a measurable directory")
	}
	dev := uint64(info.Dev)
	return resolved, StorageFilesystem{Device: fmt.Sprintf("%d:%d", unix.Major(dev), unix.Minor(dev)),
		TotalBytes: fs.Blocks * uint64(fs.Bsize), AvailableBytes: fs.Bavail * uint64(fs.Bsize)}, nil
}
