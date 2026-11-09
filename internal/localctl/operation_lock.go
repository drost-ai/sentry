package localctl

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The lock is beside the owned root, so a first apply can hold it before the
// root exists. All public platform mutation/start paths share this lock.
func lockProfileOperation(p *Profile) (func(), error) {
	root, err := canonicalOperationRoot(p)
	if err != nil {
		return nil, err
	}
	parent := filepath.Dir(root)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return nil, err
	}
	parent, err = filepath.EvalSymlinks(parent)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(parent, filepath.Base(root)+".operation.lock")
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Getuid()) || st.Mode&0077 != 0 {
		unix.Close(fd)
		return nil, errors.New("installation operation lock is not an owner-only regular file")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("another operation owns this installation: %w", err)
	}
	return func() { unix.Flock(fd, unix.LOCK_UN); unix.Close(fd) }, nil
}

// Resolve parent aliases consistently and reject a symlink as the owned root.
// Otherwise two lexical roots could lock different siblings of the same state.
func canonicalOperationRoot(p *Profile) (string, error) {
	root, err := filepath.Abs(p.Layout().Root)
	if err != nil {
		return "", err
	}
	parent := filepath.Dir(root)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", err
	}
	parent, err = filepath.EvalSymlinks(parent)
	if err != nil {
		return "", err
	}
	root = filepath.Join(parent, filepath.Base(root))
	info, err := os.Lstat(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.IsDir()) {
		return "", errors.New("installation root must be a real directory, not a symlink or other object")
	}
	return root, nil
}
