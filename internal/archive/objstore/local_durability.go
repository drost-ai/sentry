package objstore

import (
	"errors"
	"os"
	"path/filepath"
	"sort"

	"github.com/drost-ai/sentry/internal/durable"
)

// localBarriers makes required durability boundaries observable and injectable
// per adapter instance. Nil functions use the real platform barriers.
type localBarriers struct {
	files func([]*os.File) error
	dirs  func([]string) error
}

func (b localBarriers) syncFiles(fs []*os.File) error {
	if b.files != nil {
		return b.files(fs)
	}
	return durable.SyncFiles(fs)
}
func (b localBarriers) syncDirs(ds []string) error {
	if b.dirs != nil {
		return b.dirs(ds)
	}
	return durable.SyncDirs(ds)
}

// directoryAncestors includes every ancestor, deepest first. Repeating this
// during Open also covers directories left visible by a failed earlier attempt;
// existence alone is not evidence that their parent entries were synchronized.
func directoryAncestors(paths ...string) ([]string, error) {
	set := map[string]bool{}
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		abs, err = filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, err
		}
		for {
			set[abs] = true
			parent := filepath.Dir(abs)
			if parent == abs {
				break
			}
			abs = parent
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) == len(out[j]) {
			return out[i] < out[j]
		}
		return len(out[i]) > len(out[j])
	})
	return out, nil
}
func (b localBarriers) syncTree(paths ...string) error {
	dirs, err := directoryAncestors(paths...)
	if err != nil {
		return err
	}
	return b.syncDirs(dirs)
}
func (b localBarriers) syncOwner(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	err = b.syncFiles([]*os.File{f})
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}
func (l *Local) writeSynced(path string, data []byte) (returnErr error) {
	return l.writeSyncedFile(path, data, true)
}

// writeVersionMetadata leaves only the rename's directory barrier to
// writeVersion, which synchronizes the key directory and temporary namespace
// together before acknowledging or caching the version. File contents still
// become durable before metadata is made visible. The initial parent-directory
// barrier and all recovery readers' complete barriers remain required.
func (l *Local) writeVersionMetadata(path string, data []byte) error {
	return l.writeSyncedFile(path, data, false)
}

func (l *Local) writeSyncedFile(path string, data []byte, syncDirectory bool) (returnErr error) {
	f, err := os.OpenFile(path+".tmp", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		if renamed {
			return
		}
		if err := os.Remove(path + ".tmp"); err != nil && !os.IsNotExist(err) {
			returnErr = errors.Join(returnErr, err)
		}
		returnErr = errors.Join(returnErr, l.barriers.syncDirs([]string{filepath.Dir(path)}))
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := l.barriers.syncFiles([]*os.File{f}); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		return err
	}
	renamed = true
	if !syncDirectory {
		return nil
	}
	return l.barriers.syncDirs([]string{filepath.Dir(path)})
}

// A bounded cache avoids repeating filesystem barriers on every range read of
// an immutable version. The complete metadata value participates in the key.
// New processes/handles confirm from the filesystem; failures are never cached.
const localDurableCacheLimit = 256

type localVersion struct {
	key  string
	meta localMeta
}

func (l *Local) noteDurable(key string, m localMeta) {
	l.durableMu.Lock()
	defer l.durableMu.Unlock()
	v := localVersion{key, m}
	if l.durableVersions == nil {
		l.durableVersions = map[localVersion]bool{}
	}
	if l.durableVersions[v] {
		return
	}
	if len(l.durableOrder) < localDurableCacheLimit {
		l.durableOrder = append(l.durableOrder, v)
	} else {
		delete(l.durableVersions, l.durableOrder[l.durableNext])
		l.durableOrder[l.durableNext] = v
		l.durableNext = (l.durableNext + 1) % localDurableCacheLimit
	}
	l.durableVersions[v] = true
}
func (l *Local) confirmDurable(key string, m localMeta) error {
	l.durableMu.Lock()
	ok := l.durableVersions[localVersion{key, m}]
	l.durableMu.Unlock()
	if ok {
		return nil
	}
	// File contents were synced before their names became visible. Repair all
	// publication links before Head/List/Read can be used as recovery evidence.
	if err := l.barriers.syncDirs([]string{l.keyDir(key), filepath.Join(l.root, "objects"), filepath.Join(l.root, "tmp")}); err != nil {
		return err
	}
	l.noteDurable(key, m)
	return nil
}

// Confirm absence as well as presence. A failed earlier cleanup may have
// unlinked names without completing its directory barrier.
func (l *Local) confirmAbsent(key string) error {
	dirs := []string{filepath.Join(l.root, "objects"), filepath.Join(l.root, "tmp")}
	dir := l.keyDir(key)
	if _, err := os.Stat(dir); err == nil {
		dirs = append(dirs, dir)
	} else if !os.IsNotExist(err) {
		return err
	}
	return l.barriers.syncDirs(dirs)
}
