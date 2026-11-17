package objstore

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/drost-ai/sentry/internal/durable"
)

// Local is the deterministic local archive adapter for engineering
// profiles: a directory of immutable object versions with the same
// contract as the S3 adapter. Every version is written to a new file,
// synced and renamed into place; nothing is ever overwritten. The
// directory is bound to one installation by OWNER.json and never adopted
// by another. Roles restrict operations as IAM would: a writer cannot
// delete, a reader can only read, a deleter can only list and delete.
type Local struct {
	root            string
	role            Role
	mu              *sync.Mutex
	barriers        localBarriers
	durableMu       sync.Mutex
	durableVersions map[localVersion]bool
	durableOrder    []localVersion
	durableNext     int
	// Per-instance deletion seams for deterministic filesystem fault tests.
	deleteRemove func(string) error
	deleteSync   func(string) error
}

// Role names the operations a store handle may perform.
type Role string

// Roles.
const (
	RoleWriter  Role = "writer"
	RoleReader  Role = "reader"
	RoleDeleter Role = "deleter"
)

var localLocks sync.Map // root -> *sync.Mutex

// ErrLocalLock identifies a local archive lock acquisition failure before mutation.
var ErrLocalLock = errors.New("objstore: cannot acquire the local archive lock")

type localOwner struct {
	Format       string `json:"format"`
	Installation string `json:"installation"`
}

type localMeta struct {
	VersionID    string    `json:"version_id"`
	Seq          int       `json:"seq"`
	Size         int64     `json:"size"`
	Checksum     string    `json:"checksum"`
	ETag         string    `json:"etag"`
	DeleteMarker bool      `json:"delete_marker,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	LockedUntil  time.Time `json:"locked_until,omitempty"`
}

// OpenLocal opens (creating if empty) the archive directory for
// installation with role.
func OpenLocal(root, installation string, role Role) (*Local, error) {
	return openLocal(root, installation, role, localBarriers{})
}
func openLocal(root, installation string, role Role, barriers localBarriers) (*Local, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	canonical, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	canonical, err = filepath.EvalSymlinks(canonical)
	if err != nil {
		return nil, err
	}
	root = canonical
	owner := filepath.Join(root, "OWNER.json")
	data, err := os.ReadFile(owner)
	switch {
	case err == nil:
		var o localOwner
		if json.Unmarshal(data, &o) != nil || o.Format != "drost.sentry.local-archive.v1" || o.Installation != installation {
			return nil, fmt.Errorf("local archive %s belongs to another installation; refusing to adopt it", root)
		}
	case errors.Is(err, os.ErrNotExist):
		entries, err := os.ReadDir(root)
		if err != nil {
			return nil, err
		}
		if len(entries) > 0 {
			return nil, fmt.Errorf("local archive %s is not empty and has no owner marker; refusing to adopt it", root)
		}
		doc, _ := json.Marshal(localOwner{Format: "drost.sentry.local-archive.v1", Installation: installation})
		f, err := os.OpenFile(owner, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		_, werr := f.Write(doc)
		cerr := f.Close()
		if err := errors.Join(werr, cerr); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	// Reopening after a failed initialization repeats the owner barrier as well.
	if err := barriers.syncOwner(owner); err != nil {
		return nil, err
	}
	for _, d := range []string{"objects", "uploads", "tmp"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			return nil, err
		}
	}
	if err := barriers.syncTree(filepath.Join(root, "objects"), filepath.Join(root, "uploads"), filepath.Join(root, "tmp")); err != nil {
		return nil, err
	}
	m, _ := localLocks.LoadOrStore(root, &sync.Mutex{})
	return &Local{root: root, role: role, mu: m.(*sync.Mutex), barriers: barriers}, nil
}

func (l *Local) Kind() string { return "local" }

func (l *Local) allow(op string, roles ...Role) error {
	for _, r := range roles {
		if l.role == r {
			return nil
		}
	}
	return fmt.Errorf("%w: role %s may not %s", ErrDenied, l.role, op)
}

// lock serializes mutations across goroutines and processes.
func (l *Local) lock() (func(), error) {
	l.mu.Lock()
	f, err := os.OpenFile(filepath.Join(l.root, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		l.mu.Unlock()
		return nil, fmt.Errorf("%w: %w", ErrLocalLock, err)
	}
	if err := lockFile(int(f.Fd()), syscall.Flock); err != nil {
		closeErr := f.Close()
		l.mu.Unlock()
		return nil, fmt.Errorf("%w: %w", ErrLocalLock, errors.Join(err, closeErr))
	}
	return func() {
		// Closing the only descriptor releases its flock. The mutation may
		// already be durable, so acquisition errors are reported separately.
		f.Close()
		l.mu.Unlock()
	}, nil
}

func lockFile(fd int, flock func(int, int) error) error {
	for {
		err := flock(fd, syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

func (l *Local) keyDir(key string) string {
	return filepath.Join(l.root, "objects", hex.EncodeToString([]byte(key)))
}

func (l *Local) versions(key string) ([]localMeta, error) {
	entries, err := os.ReadDir(l.keyDir(key))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name()] = true
	}
	for _, e := range entries {
		name := e.Name()
		base := ""
		if strings.HasSuffix(name, ".data") {
			base = strings.TrimSuffix(name, ".data")
		}
		if strings.HasSuffix(name, ".meta.tmp") {
			base = strings.TrimSuffix(name, ".meta.tmp")
		}
		if base != "" && !names[base+".meta"] {
			return nil, ErrIncomplete
		}
	}
	var out []localMeta
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".meta") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(l.keyDir(key), e.Name()))
		if err != nil {
			return nil, err
		}
		var m localMeta
		if err := json.Unmarshal(data, &m); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out, nil
}

func randomID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func etag(data []byte) string {
	s := md5.Sum(data)
	return `"` + hex.EncodeToString(s[:]) + `"`
}

type localBodyPart struct {
	reader   io.Reader
	size     int64
	checksum string
}

type localVersionInput struct {
	parts        []localBodyPart
	multipart    bool
	deleteMarker bool
}

var (
	errLocalSize     = errors.New("objstore: body size differs from the declared size")
	errLocalChecksum = errors.New("objstore: body does not match its checksum")
)

// stageLocalPart copies and hashes the declared extent in one pass, then
// checks for EOF. Only the caller can publish the staged bytes.
func stageLocalPart(dst io.Writer, part localBodyPart, buf []byte) ([]byte, error) {
	if part.size < 0 {
		return nil, errLocalSize
	}
	hash := sha256.New()
	n, err := io.CopyBuffer(io.MultiWriter(dst, hash), io.LimitReader(part.reader, part.size), buf)
	if err != nil {
		return nil, err
	}
	if n != part.size {
		return nil, errLocalSize
	}
	var extra [1]byte
	if _, err := io.ReadFull(part.reader, extra[:]); err != io.EOF {
		if err == nil {
			return nil, errLocalSize
		}
		return nil, err
	}
	sum := hash.Sum(nil)
	if part.checksum != "" && part.checksum != base64.StdEncoding.EncodeToString(sum) {
		return nil, errLocalChecksum
	}
	return sum, nil
}

// writeVersion stores data as the next version of key (caller holds the
// lock).
func (l *Local) writeVersion(key string, input localVersionInput) (result localMeta, returnErr error) {
	vs, err := l.versions(key)
	if err != nil {
		return localMeta{}, err
	}
	m := localMeta{VersionID: randomID(), Seq: len(vs) + 1, DeleteMarker: input.deleteMarker, CreatedAt: time.Now().UTC()}
	if len(vs) > 0 {
		m.Seq = vs[len(vs)-1].Seq + 1
	}
	dir := l.keyDir(key)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return m, err
	}
	if err := l.barriers.syncDirs([]string{dir, filepath.Join(l.root, "objects")}); err != nil {
		return m, err
	}
	tmp, err := os.CreateTemp(filepath.Join(l.root, "tmp"), "v-*")
	if err != nil {
		return m, err
	}
	base := fmt.Sprintf("%08d-%s", m.Seq, m.VersionID)
	dataPath, metaPath := filepath.Join(dir, base+".data"), filepath.Join(dir, base+".meta")
	defer func() {
		// Before metadata publication this attempt owns all these paths.
		// Roll back only unpublished artifacts; a visible version may already
		// be used by a recovery reader and must never be removed here.
		if _, err := os.Stat(metaPath); err == nil {
			return
		} else if !errors.Is(err, os.ErrNotExist) {
			returnErr = errors.Join(returnErr, err)
			return
		}
		var cleanup []error
		for _, path := range []string{tmp.Name(), dataPath, metaPath + ".tmp"} {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				cleanup = append(cleanup, err)
			}
		}
		cleanup = append(cleanup, l.barriers.syncDirs([]string{dir, filepath.Join(l.root, "tmp")}))
		returnErr = errors.Join(append([]error{returnErr}, cleanup...)...)
	}()
	md := md5.New()
	if !input.deleteMarker {
		// Use large writes to avoid waiting behind concurrent device flushes
		// for every small write. Multipart verifies each staged extent in the
		// same pass that assembles it and stores the S3 composite checksum.
		buf := make([]byte, 1<<20)
		dst := io.MultiWriter(tmp, md)
		digests := make([][]byte, 0, len(input.parts))
		for _, part := range input.parts {
			sum, err := stageLocalPart(dst, part, buf)
			if err != nil {
				tmp.Close()
				return m, err
			}
			m.Size += part.size
			digests = append(digests, sum)
		}
		if input.multipart {
			m.Checksum = compositeChecksum(digests)
		} else {
			m.Checksum = base64.StdEncoding.EncodeToString(digests[0])
		}
	}
	m.ETag = `"` + hex.EncodeToString(md.Sum(nil)) + `"`
	if err := l.barriers.syncFiles([]*os.File{tmp}); err != nil {
		tmp.Close()
		return m, err
	}
	if err := tmp.Close(); err != nil {
		return m, err
	}
	if err := os.Rename(tmp.Name(), dataPath); err != nil {
		return m, err
	}
	meta, _ := json.Marshal(m)
	if err := l.writeVersionMetadata(metaPath, meta); err != nil {
		return m, err
	}
	if err := l.barriers.syncDirs([]string{dir, filepath.Join(l.root, "tmp")}); err != nil {
		return m, err
	}
	l.noteDurable(key, m)
	return m, nil
}

func toVersion(key string, m localMeta, latest bool) Version {
	return Version{Key: key, VersionID: m.VersionID, Size: m.Size, Checksum: m.Checksum, ETag: m.ETag, Latest: latest, DeleteMarker: m.DeleteMarker}
}

func (l *Local) PutIfAbsent(_ context.Context, key string, body io.ReadSeeker, size int64, checksum string) (Version, error) {
	if err := l.allow("put", RoleWriter); err != nil {
		return Version{}, err
	}
	unlock, err := l.lock()
	if err != nil {
		return Version{}, err
	}
	defer unlock()
	vs, err := l.versions(key)
	if err != nil {
		return Version{}, err
	}
	if len(vs) > 0 && !vs[len(vs)-1].DeleteMarker {
		return Version{}, ErrExists
	}
	m, err := l.writeVersion(key, localVersionInput{
		parts: []localBodyPart{{reader: body, size: size, checksum: checksum}},
	})
	if err != nil {
		return Version{}, err
	}
	return toVersion(key, m, true), nil
}

func (l *Local) uploadDir(id string) string { return filepath.Join(l.root, "uploads", id) }

func (l *Local) CreateUpload(_ context.Context, key string) (string, error) {
	if err := l.allow("upload", RoleWriter); err != nil {
		return "", err
	}
	id := randomID()
	if err := os.MkdirAll(l.uploadDir(id), 0o700); err != nil {
		return "", err
	}
	if err := l.barriers.syncDirs([]string{l.uploadDir(id), filepath.Join(l.root, "uploads")}); err != nil {
		return "", err
	}
	if err := l.writeSynced(filepath.Join(l.uploadDir(id), "key"), []byte(key)); err != nil {
		return "", err
	}
	return id, nil
}

func (l *Local) uploadKey(id string) (string, error) {
	data, err := os.ReadFile(filepath.Join(l.uploadDir(id), "key"))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotFound
	}
	return string(data), err
}

func (l *Local) UploadPart(_ context.Context, key, uploadID string, number int, body io.ReadSeeker, size int64, checksum string) (Part, error) {
	if err := l.allow("upload", RoleWriter); err != nil {
		return Part{}, err
	}
	if k, err := l.uploadKey(uploadID); err != nil || k != key {
		return Part{}, ErrNotFound
	}
	path := filepath.Join(l.uploadDir(uploadID), fmt.Sprintf("part-%05d", number))
	if checksum == "" {
		return Part{}, errLocalChecksum
	}
	// Keep a previously staged part intact until its replacement has passed
	// validation. A temporary file is never a candidate for completion.
	f, err := os.CreateTemp(l.uploadDir(uploadID), "part-stage-*")
	if err != nil {
		return Part{}, err
	}
	defer os.Remove(f.Name())
	mh := md5.New()
	part := localBodyPart{reader: body, size: size, checksum: checksum}
	if _, err := stageLocalPart(io.MultiWriter(f, mh), part, make([]byte, 1<<20)); err != nil {
		f.Close()
		return Part{}, err
	}
	if err := l.barriers.syncFiles([]*os.File{f}); err != nil {
		f.Close()
		return Part{}, err
	}
	if err := f.Close(); err != nil {
		return Part{}, err
	}
	if err := os.Remove(path + ".meta"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Part{}, err
	}
	if err := os.Rename(f.Name(), path+".data"); err != nil {
		return Part{}, err
	}
	p := Part{Number: number, ETag: `"` + hex.EncodeToString(mh.Sum(nil)) + `"`, Size: size, Checksum: checksum}
	meta, _ := json.Marshal(p)
	if err := l.writeSynced(path+".meta", meta); err != nil {
		return Part{}, err
	}
	return p, nil
}

func (l *Local) ListParts(_ context.Context, key, uploadID string) ([]Part, error) {
	if err := l.allow("list parts", RoleWriter); err != nil {
		return nil, err
	}
	if k, err := l.uploadKey(uploadID); err != nil || k != key {
		return nil, ErrNotFound
	}
	entries, err := os.ReadDir(l.uploadDir(uploadID))
	if err != nil {
		return nil, err
	}
	if err := l.barriers.syncDirs([]string{l.uploadDir(uploadID), filepath.Join(l.root, "uploads")}); err != nil {
		return nil, err
	}
	var parts []Part
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".meta") {
			continue
		}
		data, _ := os.ReadFile(filepath.Join(l.uploadDir(uploadID), e.Name()))
		var p Part
		if json.Unmarshal(data, &p) == nil {
			parts = append(parts, p)
		}
	}
	sort.Slice(parts, func(i, j int) bool { return parts[i].Number < parts[j].Number })
	return parts, nil
}

func (l *Local) CompleteUpload(ctx context.Context, key, uploadID string, parts []Part) (Version, error) {
	if err := l.allow("complete", RoleWriter); err != nil {
		return Version{}, err
	}
	stored, err := l.ListParts(ctx, key, uploadID)
	if err != nil {
		return Version{}, err
	}
	byNum := map[int]Part{}
	for _, p := range stored {
		byNum[p.Number] = p
	}
	if len(parts) == 0 {
		return Version{}, errors.New("objstore: multipart assembly requires at least one part")
	}
	input := localVersionInput{parts: make([]localBodyPart, 0, len(parts)), multipart: true}
	var files []*os.File
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	last := 0
	for i, p := range parts {
		s, ok := byNum[p.Number]
		if !ok || p.Number <= last || s.ETag != p.ETag {
			return Version{}, errors.New("objstore: part missing, out of order or changed")
		}
		if i < len(parts)-1 && s.Size < 5<<20 {
			return Version{}, errors.New("objstore: parts other than the last must be at least 5 MiB")
		}
		last = p.Number
		f, err := os.Open(filepath.Join(l.uploadDir(uploadID), fmt.Sprintf("part-%05d.data", p.Number)))
		if err != nil {
			return Version{}, err
		}
		files = append(files, f)
		if s.Checksum == "" {
			return Version{}, errLocalChecksum
		}
		input.parts = append(input.parts, localBodyPart{reader: f, size: s.Size, checksum: s.Checksum})
	}
	unlock, err := l.lock()
	if err != nil {
		return Version{}, err
	}
	defer unlock()
	vs, err := l.versions(key)
	if err != nil {
		return Version{}, err
	}
	if len(vs) > 0 && !vs[len(vs)-1].DeleteMarker {
		return Version{}, ErrExists
	}
	m, err := l.writeVersion(key, input)
	if err != nil {
		return Version{}, err
	}
	os.RemoveAll(l.uploadDir(uploadID))
	return toVersion(key, m, true), nil
}

func (l *Local) AbortUpload(_ context.Context, key, uploadID string) error {
	if err := l.allow("abort", RoleWriter); err != nil {
		return err
	}
	if k, err := l.uploadKey(uploadID); err != nil || k != key {
		return ErrNotFound
	}
	return os.RemoveAll(l.uploadDir(uploadID))
}

func (l *Local) ListUploads(_ context.Context, prefix string) ([]Upload, error) {
	if err := l.allow("list uploads", RoleWriter); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(l.root, "uploads"))
	if err != nil {
		return nil, err
	}
	var out []Upload
	for _, e := range entries {
		k, err := l.uploadKey(e.Name())
		if err == nil && strings.HasPrefix(k, prefix) {
			out = append(out, Upload{Key: k, UploadID: e.Name()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key+out[i].UploadID < out[j].Key+out[j].UploadID })
	return out, nil
}

func (l *Local) find(key, versionID string) (localMeta, bool, error) {
	vs, err := l.versions(key)
	if err != nil {
		return localMeta{}, false, err
	}
	if len(vs) == 0 {
		return localMeta{}, false, ErrNotFound
	}
	if versionID == "" {
		m := vs[len(vs)-1]
		return m, !m.DeleteMarker, nil
	}
	for i, m := range vs {
		if m.VersionID == versionID {
			return m, i == len(vs)-1, nil
		}
	}
	return localMeta{}, false, ErrNotFound
}

func (l *Local) Head(_ context.Context, key, versionID string) (Version, error) {
	if err := l.allow("read", RoleWriter, RoleReader); err != nil {
		return Version{}, err
	}
	m, latest, err := l.find(key, versionID)
	if errors.Is(err, ErrNotFound) {
		if barrierErr := l.confirmAbsent(key); barrierErr != nil {
			return Version{}, barrierErr
		}
	}
	if err != nil {
		return Version{}, err
	}
	if m.VersionID == "" || m.DeleteMarker {
		return Version{}, ErrNotFound
	}
	if err := l.confirmDurable(key, m); err != nil {
		return Version{}, err
	}
	return toVersion(key, m, latest), nil
}

type fileSection struct {
	*io.SectionReader
	f *os.File
}

func (s fileSection) Close() error { return s.f.Close() }

func (l *Local) GetRange(_ context.Context, key, versionID string, off, n int64) (io.ReadCloser, error) {
	if err := l.allow("read", RoleWriter, RoleReader); err != nil {
		return nil, err
	}
	m, _, err := l.find(key, versionID)
	if errors.Is(err, ErrNotFound) {
		if barrierErr := l.confirmAbsent(key); barrierErr != nil {
			return nil, barrierErr
		}
	}
	if err != nil {
		return nil, err
	}
	if m.VersionID == "" || m.DeleteMarker {
		return nil, ErrNotFound
	}
	if err := l.confirmDurable(key, m); err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(l.keyDir(key), fmt.Sprintf("%08d-%s.data", m.Seq, m.VersionID)))
	if errors.Is(err, os.ErrNotExist) {
		if err := l.confirmAbsent(key); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return fileSection{io.NewSectionReader(f, off, n), f}, nil
}

func (l *Local) ListVersions(_ context.Context, prefix string) ([]Version, error) {
	if err := l.allow("list", RoleWriter, RoleReader, RoleDeleter); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(l.root, "objects"))
	if err != nil {
		return nil, err
	}
	if err := l.barriers.syncDirs([]string{filepath.Join(l.root, "objects"), filepath.Join(l.root, "tmp")}); err != nil {
		return nil, err
	}
	var out []Version
	for _, e := range entries {
		raw, err := hex.DecodeString(e.Name())
		if err != nil || !strings.HasPrefix(string(raw), prefix) {
			continue
		}
		vs, err := l.versions(string(raw))
		if err != nil {
			return nil, err
		}
		for i, m := range vs {
			if err := l.confirmDurable(string(raw), m); err != nil {
				return nil, err
			}
			out = append(out, toVersion(string(raw), m, i == len(vs)-1))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Key != out[j].Key {
			return out[i].Key < out[j].Key
		}
		return out[i].VersionID < out[j].VersionID
	})
	return out, nil
}

func (l *Local) removeDeletedPath(path string) error {
	if l.deleteRemove != nil {
		return l.deleteRemove(path)
	}
	return os.Remove(path)
}
func (l *Local) syncDeletedDirectory(path string) error {
	if l.deleteSync != nil {
		return l.deleteSync(path)
	}
	return durable.SyncDirs([]string{path})
}

// Called under the object-store lock after the exact version's files are gone.
// Never recurse: another version or an incomplete file keeps its directory.
func (l *Local) finishDeletedKeyDirectory(dir string) error {
	if err := l.syncDeletedDirectory(dir); err != nil {
		return err
	}
	if dir == filepath.Join(l.root, "objects") {
		// Empty-key compatibility must never turn version cleanup into
		// removal of the structural object namespace itself.
		return nil
	}
	if err := l.removeDeletedPath(dir); errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) {
		return nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return l.syncDeletedDirectory(filepath.Dir(dir))
}

func (l *Local) DeleteVersion(_ context.Context, key, versionID string) error {
	if err := l.allow("delete", RoleDeleter); err != nil {
		return err
	}
	if versionID == "" {
		return errors.New("objstore: deletion needs an exact version")
	}
	unlock, err := l.lock()
	if err != nil {
		return err
	}
	defer unlock()
	dir := l.keyDir(key)
	m, _, err := l.find(key, versionID)
	if errors.Is(err, ErrNotFound) {
		// An absent manifest with leftover bytes is not proof of an authorized
		// deletion: its former retention lock is unknown. Keep those bytes and
		// report the inconsistency instead of claiming successful erasure.
		entries, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) {
			// An earlier attempt may have unlinked the last key directory but
			// failed its parent barrier. An absent retry still owes that sync.
			return l.syncDeletedDirectory(filepath.Dir(dir))
		}
		if err != nil {
			return err
		}
		suffix := "-" + versionID + ".data"
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, suffix) {
				continue
			}
			sequence, err := strconv.Atoi(strings.TrimSuffix(name, suffix))
			if err == nil && sequence > 0 {
				return errors.New("objstore: exact-version bytes remain without their metadata; deletion cannot be confirmed")
			}
		}
		// The last attempt may have removed both files but failed its final
		// directory sync. A retry must not acknowledge before that barrier.
		return l.finishDeletedKeyDirectory(dir)
	}
	if err != nil {
		return err
	}
	if time.Now().Before(m.LockedUntil) {
		return ErrLocked
	}
	base := filepath.Join(dir, fmt.Sprintf("%08d-%s", m.Seq, m.VersionID))
	// Keep the manifest until the bytes are gone, so any error has a durable
	// retry handle. A missing data file is an idempotent partial deletion.
	if err := l.removeDeletedPath(base + ".data"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// A crash must not persist manifest removal before data removal. Sync the
	// first unlink while its retry metadata is still present.
	if err := l.syncDeletedDirectory(dir); err != nil {
		return err
	}
	if err := l.removeDeletedPath(base + ".meta"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return l.finishDeletedKeyDirectory(dir)
}

// Lock sets a retention lock on a version (tests of locked deletion).
func (l *Local) Lock(key, versionID string, until time.Time) error {
	unlock, err := l.lock()
	if err != nil {
		return err
	}
	defer unlock()
	m, _, err := l.find(key, versionID)
	if err != nil {
		return err
	}
	m.LockedUntil = until
	meta, _ := json.Marshal(m)
	path := filepath.Join(l.keyDir(key), fmt.Sprintf("%08d-%s.meta", m.Seq, m.VersionID))
	return l.writeSynced(path, meta)
}

func (l *Local) Preflight(context.Context) (BucketReport, error) {
	return BucketReport{Versioning: "Enabled", LifecycleKnown: true, EncryptionKnown: true}, nil
}

var _ = strconv.Itoa
