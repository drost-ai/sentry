package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/drost-ai/sentry/internal/archive/segment"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/durable"
	"github.com/drost-ai/sentry/internal/keys"
	"github.com/drost-ai/sentry/internal/seal"
)

const sharedFileClass = "local-catalog.v1"
const maxSharedMembers = 128
const maxSharedBytes = 8 << 20

// These files hold the existing independently authenticated SSB1 envelopes
// inside DSA1. No plaintext or new cryptographic primitive is introduced.
// Publication, member retirement and relocation still belong to the catalog.
type sharedFileFacts struct {
	Kind      string    `json:"kind"`
	ID        string    `json:"file_id"`
	Target    string    `json:"target"`
	Size      int64     `json:"size"`
	SHA256    string    `json:"cipher_sha256"`
	CreatedAt time.Time `json:"created_at"`
	Members   int       `json:"members"`
}
type sharedEnvelopeLocation struct {
	FileID string `json:"file_id"`
	Part   string `json:"part"`
	MAC    string `json:"binding_mac"`
}
type sharedCipherMember struct {
	EvidenceID string
	Ciphertext []byte
}
type preparedSharedFile struct {
	facts   sharedFileFacts
	ids     []string
	parts   []string
	release func()
}

func sharedKeyContext(b keys.Binding) string {
	raw, _ := json.Marshal(b)
	return "platform/shared-payload-key/v1/" + string(raw)
}
func (s *Store) unwrapSharedKey(_ context.Context, w keys.WrappedKey, b keys.Binding) ([]byte, error) {
	if w.Provider != keys.ProviderLocal || w.KeyRef != "platform/"+s.key.ID() || w.Version != "shared-local.v1" {
		return nil, keys.ErrMismatch
	}
	key, err := seal.OpenBytes(s.key, sharedKeyContext(b), w.Ciphertext, 32)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%w: shared payload key", ErrIntegrity)
	}
	return key, nil
}
func (s *Store) sharedLocationMAC(f sharedFileFacts, id, digest, part string) string {
	raw, _ := json.Marshal(struct {
		Catalog, Installation, EvidenceID, Digest, File, Target, Part, Checksum, Kind string
		Size                                                                          int64
	}{s.catalogID, s.inst, id, digest, f.ID, f.Target, part, f.SHA256, f.Kind, f.Size})
	return s.MAC([]byte("shared-envelope-location/v1"), raw)
}
func (p *preparedSharedFile) location(s *Store, i int, id, digest string) (sharedEnvelopeLocation, error) {
	if i < 0 || i >= len(p.ids) || p.ids[i] != id || digest == "" {
		return sharedEnvelopeLocation{}, ErrIntegrity
	}
	return sharedEnvelopeLocation{p.facts.ID, p.parts[i], s.sharedLocationMAC(p.facts, id, digest, p.parts[i])}, nil
}

// prepareSharedFile writes immutable bytes before any publication transaction.
// The returned lifetime keeps directory ownership and the upload pin through
// publication or an uncertain commit result. Release never deletes the file:
// only a collector with current catalog facts may classify it as unreferenced.
func (s *Store) prepareSharedFile(target string, members []sharedCipherMember) (*preparedSharedFile, error) {
	return s.prepareSharedFileNamed(target, "envelope", members, nil)
}
func sharedClass(kind string) string { return sharedFileClass + "/" + kind }
func (s *Store) prepareSharedFileNamed(target, kind string, members []sharedCipherMember, aliases []string) (out *preparedSharedFile, err error) {
	if kind != "envelope" && kind != "blob" {
		return nil, ErrIntegrity
	}
	if len(aliases) != 0 && len(aliases) != len(members) {
		return nil, ErrIntegrity
	}
	if !contract.ValidName(target) || len(members) == 0 || len(members) > maxSharedMembers {
		return nil, errors.New("invalid shared payload group")
	}
	total := 0
	for _, m := range members {
		if !contract.ValidEvidenceID(m.EvidenceID) || len(m.Ciphertext) == 0 || len(m.Ciphertext) > MaxEnvelopeBytes+4096 {
			return nil, errors.New("invalid shared payload member")
		}
		if len(m.Ciphertext) > maxSharedBytes-total {
			return nil, errors.New("shared payload group exceeds byte bound")
		}
		total += len(m.Ciphertext)
	}
	end, err := s.operation()
	if err != nil {
		return nil, err
	}
	id := contract.NewID("bl")
	unpin := s.leases.inFlight(id)
	var once sync.Once
	release := func() { once.Do(func() { unpin(); end() }) }
	defer func() {
		if err != nil {
			release()
		}
	}()
	path := s.blobPath(id)
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	for _, p := range []string{filepath.Join(s.dir, "blobs"), dir} {
		info, e := os.Lstat(p)
		if e != nil {
			return nil, e
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("shared payload directory is not private")
		}
	}
	fd, e := syscall.Open(path, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	dek := make([]byte, 32)
	if _, err = rand.Read(dek); err != nil {
		return nil, err
	}
	defer clear(dek)
	header := segment.Header{SegmentID: id, Installation: s.inst, Target: target, Class: sharedClass(kind), CreatedAt: s.clock()}
	header.Format = segment.Format
	wrapped, e := seal.SealBytes(s.key, sharedKeyContext(header.Binding()), dek)
	if e != nil {
		return nil, e
	}
	header.Key = keys.WrappedKey{Provider: keys.ProviderLocal, KeyRef: "platform/" + s.key.ID(), Version: "shared-local.v1", Ciphertext: wrapped}
	writer, e := segment.NewWriter(file, header, dek)
	if e != nil {
		return nil, e
	}
	out = &preparedSharedFile{facts: sharedFileFacts{Kind: kind, ID: id, Target: target, CreatedAt: header.CreatedAt, Members: len(members)}, ids: make([]string, len(members)), parts: make([]string, len(members)), release: release}
	for i, m := range members {
		part := fmt.Sprintf("envelope-%04x", i)
		if len(aliases) > 0 {
			part = aliases[i]
		}
		if _, err = writer.Add(m.EvidenceID, part, bytes.NewReader(m.Ciphertext)); err != nil {
			return nil, err
		}
		out.ids[i], out.parts[i] = m.EvidenceID, part
	}
	summary, e := writer.Close()
	if e != nil {
		return nil, e
	}
	if err = file.Sync(); err != nil {
		return nil, err
	}
	if err = file.Close(); err != nil {
		return nil, err
	}
	if err = durable.SyncDirs([]string{dir, filepath.Join(s.dir, "blobs"), s.dir}); err != nil {
		return nil, err
	}
	out.facts.Size, out.facts.SHA256 = summary.Size, summary.SHA256
	return out, nil
}

// readSharedEnvelope must run inside a Store transaction: its payload scope
// protects this snapshot's resolved location until all bytes are in memory.
func (t *Tx) readSharedEnvelope(f sharedFileFacts, location sharedEnvelopeLocation, target, id, digest string) ([]byte, error) {
	s := t.s
	if !contract.ValidID("bl", f.ID) || f.ID != location.FileID || f.Target != target || f.Members < 1 || f.Members > maxSharedMembers || f.Size < 1 || f.Size > maxSharedBytes+(1<<20) || digest == "" || subtle.ConstantTimeCompare([]byte(location.MAC), []byte(s.sharedLocationMAC(f, id, digest, location.Part))) != 1 {
		return nil, fmt.Errorf("%w: shared envelope binding", ErrIntegrity)
	}
	opened, release, err := s.acquireSharedIndex(f)
	if err != nil {
		return nil, err
	}
	defer release()
	entry, found := opened.Find(id, location.Part)
	if !found || entry.Size < 1 || entry.Size > MaxEnvelopeBytes+4096 {
		return nil, fmt.Errorf("%w: shared envelope member", ErrIntegrity)
	}
	reader, err := opened.OpenEntry(entry)
	if err != nil {
		return nil, fmt.Errorf("%w: shared envelope open: %v", ErrIntegrity, err)
	}
	raw, err := io.ReadAll(io.LimitReader(reader, entry.Size+1))
	if err != nil || int64(len(raw)) != entry.Size || !reader.Verified() {
		return nil, fmt.Errorf("%w: shared envelope read: %v", ErrIntegrity, err)
	}
	return raw, nil
}

const bucketSharedFiles = "shared_catalog_files"
const layoutSharedEnvelope = 2

type sharedFileRow struct {
	Revision uint64          `json:"revision"`
	Deleting bool            `json:"deleting,omitempty"`
	File     sharedFileFacts `json:"file"`
	Adopted  [2]uint64       `json:"adopted"`
}
type preparedSharedSlot struct {
	file  *preparedSharedFile
	index int
}

func (t *Tx) adoptSharedSlot(id, target, digest string, slot *preparedSharedSlot) (*sharedEnvelopeLocation, error) {
	p := slot.file
	location, err := p.location(t.s, slot.index, id, digest)
	if err != nil {
		return nil, err
	}
	if target != p.facts.Target {
		return nil, ErrIntegrity
	}
	var row sharedFileRow
	found, err := t.Get(bucketSharedFiles, p.facts.ID, &row)
	if err != nil {
		return nil, err
	}
	if found {
		if row.Deleting {
			return nil, ErrIntegrity
		}
		a, b := row.File, p.facts
		if !sameSharedFacts(a, b) {
			return nil, ErrIntegrity
		}
	} else {
		row.File = p.facts
	}
	mask := uint64(1) << uint(slot.index%64)
	if row.Adopted[slot.index/64]&mask != 0 {
		return nil, fmt.Errorf("%w: shared slot already adopted", ErrIntegrity)
	}
	row.Adopted[slot.index/64] |= mask
	if row.Revision == ^uint64(0) {
		return nil, ErrIntegrity
	}
	row.Revision++
	if err := t.Put(bucketSharedFiles, p.facts.ID, row); err != nil {
		return nil, err
	}
	if !found {
		if err := t.sharedStats(1, 0, 0, 0, p.facts.Size); err != nil {
			return nil, err
		}
		if err := t.wakeSharedFile(p.facts.ID, true); err != nil {
			return nil, err
		}
	}
	return &location, nil
}

func (t *Tx) putSharedRecord(e recordEntry, slot *preparedSharedSlot) error {
	if slot.file.facts.Kind != "envelope" {
		return ErrIntegrity
	}
	location, err := t.adoptSharedSlot(e.EvidenceID, e.Target, e.DigestMAC, slot)
	if err != nil {
		return err
	}
	e.Layout, e.Envelope, e.SharedEnvelope = layoutSharedEnvelope, nil, location
	if err := t.registerGroupSharedFile(e.Group, location.FileID); err != nil {
		return err
	}
	return t.Put(bucketRecords, e.EvidenceID, e)
}
func (t *Tx) sharedRecordEnvelope(e *recordEntry) ([]byte, error) {
	if e.SharedEnvelope == nil || len(e.Envelope) != 0 || e.ExpiredAt != nil || e.EvictedAt != nil {
		return nil, ErrIntegrity
	}
	var row sharedFileRow
	found, err := t.Get(bucketSharedFiles, e.SharedEnvelope.FileID, &row)
	if err != nil {
		return nil, err
	}
	if !found || row.Deleting || row.File.Kind != "envelope" {
		return nil, fmt.Errorf("%w: missing or retired shared file metadata", ErrIntegrity)
	}
	var index int
	if _, err := fmt.Sscanf(e.SharedEnvelope.Part, "envelope-%04x", &index); err != nil || index < 0 || index >= row.File.Members || index >= maxSharedMembers || fmt.Sprintf("envelope-%04x", index) != e.SharedEnvelope.Part || row.Adopted[index/64]&(uint64(1)<<uint(index%64)) == 0 {
		return nil, fmt.Errorf("%w: shared slot not adopted", ErrIntegrity)
	}
	return t.readSharedEnvelope(row.File, *e.SharedEnvelope, e.Target, e.EvidenceID, e.DigestMAC)
}
func (s *Store) attachSharedEnvelopes(target string, preps []*prepared) (files []*preparedSharedFile, err error) {
	defer func() {
		if err != nil {
			for _, p := range files {
				p.release()
			}
		}
	}()
	for start := 0; start < len(preps); {
		var members []sharedCipherMember
		var positions []int
		size := 0
		for start < len(preps) {
			p := preps[start]
			if p.err != nil {
				start++
				continue
			}
			if len(members) > 0 && (len(members) == maxSharedMembers || len(p.envelope) > maxSharedBytes-size) {
				break
			}
			members = append(members, sharedCipherMember{p.evidenceID, p.envelope})
			positions = append(positions, start)
			size += len(p.envelope)
			start++
		}
		if len(members) == 0 {
			continue
		}
		file, e := s.prepareSharedFile(target, members)
		if e != nil {
			return files, e
		}
		files = append(files, file)
		for i, pos := range positions {
			preps[pos].shared = &preparedSharedSlot{file, i}
		}
	}
	return files, nil
}
