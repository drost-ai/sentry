// Package segment implements the DSA1 encrypted archive segment format
// (docs/archive-format.md): whole records of one installation, target and
// retention class, encrypted under one fresh payload key per segment, with
// an encrypted index so one entry is retrieved by reading the header, the
// trailer, the index and that entry's byte range. It uses the same STREAM
// construction (AES-256-GCM, 96-bit nonce = prefix || counter || last
// flag) as SSB1, with an externally provided key; no new primitive.
package segment

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"time"

	"github.com/drost-ai/sentry/internal/keys"
)

// Format identifiers and bounds.
const (
	Format         = "drost.sentry.archive-segment.v1"
	magic          = "DSA1"
	tailMagic      = "DSA1TAIL"
	version        = 1
	prefixLen      = 9 // magic + version + header length
	trailerLen     = 32
	FrameSize      = 64 << 10
	tagSize        = 16
	MaxHeaderBytes = 64 << 10
	MaxIndexBytes  = 4 << 20
	MaxEntries     = 65536
)

// Errors. Every integrity failure wraps ErrIntegrity; nothing unverified
// is returned as complete.
var (
	ErrIntegrity = errors.New("archive segment failed integrity verification")
	ErrBinding   = errors.New("archive segment belongs to another installation, target, class or segment")
)

// ReadError is a failure to read a segment's bytes at all (the store was
// unreachable, denied the read, or lacks the version), as opposed to bytes
// that were read and failed verification (ErrIntegrity). A short read is
// an integrity failure: the object is truncated.
type ReadError struct{ Err error }

func (e *ReadError) Error() string { return "archive segment read: " + e.Err.Error() }
func (e *ReadError) Unwrap() error { return e.Err }

func readErr(what string, err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return integrity("%s: %v", what, err)
	}
	return &ReadError{Err: err}
}

// Header is the plaintext, authenticated header of a segment.
type Header struct {
	Format       string          `json:"format"`
	SegmentID    string          `json:"segment_id"`
	Installation string          `json:"installation"`
	Target       string          `json:"target"`
	Class        string          `json:"class"`
	CreatedAt    time.Time       `json:"created_at"`
	FrameSize    int             `json:"frame_size"`
	Key          keys.WrappedKey `json:"key"`
}

// Binding is the key binding of the segment.
func (h Header) Binding() keys.Binding {
	return keys.Binding{Installation: h.Installation, Target: h.Target, Class: h.Class, Unit: h.SegmentID, Format: Format}
}

// Entry is one index entry: the location and plaintext digest of one
// record part ("envelope" or a body part).
type Entry struct {
	EvidenceID  string `json:"evidence_id"`
	Part        string `json:"part"`
	Offset      int64  `json:"offset"`
	Length      int64  `json:"length"` // ciphertext bytes
	Size        int64  `json:"size"`   // plaintext bytes
	SHA256      string `json:"sha256"` // plaintext digest (encrypted with the index)
	NoncePrefix []byte `json:"nonce_prefix"`
	index       int
}

func (e Entry) name() string { return e.EvidenceID + "/" + e.Part }

type indexDoc struct {
	Entries []Entry `json:"entries"`
}

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("segment: payload key must be 256 bits")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func frameNonce(prefix []byte, counter uint32, last bool) []byte {
	n := make([]byte, 12)
	copy(n, prefix[:7])
	binary.BigEndian.PutUint32(n[7:11], counter)
	if last {
		n[11] = 1
	}
	return n
}

func entryAAD(headerSum [32]byte, index int, name string) []byte {
	nameSum := sha256.Sum256([]byte(name))
	aad := make([]byte, 0, 32+4+32)
	aad = append(aad, headerSum[:]...)
	aad = binary.BigEndian.AppendUint32(aad, uint32(index))
	return append(aad, nameSum[:]...)
}

func indexAAD(headerSum [32]byte) []byte {
	return append(append([]byte{}, headerSum[:]...), "index"...)
}

// Writer writes one segment.
type Writer struct {
	w         io.Writer
	aead      cipher.AEAD
	headerSum [32]byte
	offset    int64
	entries   []Entry
	whole     hash.Hash
	plain     []byte
	out       []byte
	closed    bool
	headerLen int
}

// write writes, hashes and counts segment bytes.
func (w *Writer) write(p []byte) error {
	if _, err := w.w.Write(p); err != nil {
		return err
	}
	w.whole.Write(p)
	w.offset += int64(len(p))
	return nil
}

// NewWriter writes h (with h.Key already the wrapped form of dek) and
// returns a Writer for the entries.
func NewWriter(w io.Writer, h Header, dek []byte) (*Writer, error) {
	h.Format, h.FrameSize = Format, FrameSize
	hj, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	if len(hj) > MaxHeaderBytes {
		return nil, errors.New("segment: header too large")
	}
	aead, err := gcm(dek)
	if err != nil {
		return nil, err
	}
	header := make([]byte, 0, prefixLen+len(hj))
	header = append(header, magic...)
	header = append(header, version)
	header = binary.BigEndian.AppendUint32(header, uint32(len(hj)))
	header = append(header, hj...)
	sw := &Writer{w: w, aead: aead, headerSum: sha256.Sum256(header), whole: sha256.New(), plain: make([]byte, FrameSize), out: make([]byte, 0, FrameSize+tagSize), headerLen: len(hj)}
	return sw, sw.write(header)
}

// Add streams one part into the segment and indexes it.
func (w *Writer) Add(evidenceID, part string, r io.Reader) (Entry, error) {
	if w.closed || len(w.entries) >= MaxEntries {
		return Entry{}, errors.New("segment: closed or full")
	}
	e := Entry{EvidenceID: evidenceID, Part: part, Offset: w.offset, NoncePrefix: make([]byte, 7), index: len(w.entries)}
	if _, err := rand.Read(e.NoncePrefix); err != nil {
		return Entry{}, err
	}
	aad := entryAAD(w.headerSum, e.index, e.name())
	digest := sha256.New()
	var counter uint32
	for {
		n, err := io.ReadFull(r, w.plain)
		last := err == io.EOF || err == io.ErrUnexpectedEOF
		if err != nil && !last {
			return Entry{}, err
		}
		digest.Write(w.plain[:n])
		e.Size += int64(n)
		w.out = w.aead.Seal(w.out[:0], frameNonce(e.NoncePrefix, counter, last), w.plain[:n], aad)
		if err := w.write(w.out); err != nil {
			return Entry{}, err
		}
		if last {
			break
		}
		if counter == ^uint32(0) {
			return Entry{}, errors.New("segment: entry too large")
		}
		counter++
	}
	e.Length = w.offset - e.Offset
	e.SHA256 = hex.EncodeToString(digest.Sum(nil))
	w.entries = append(w.entries, e)
	return e, nil
}

// Summary describes a closed segment.
type Summary struct {
	Size    int64   `json:"size"`
	SHA256  string  `json:"sha256"` // of the whole ciphertext object
	Entries []Entry `json:"entries"`
}

// Close writes the encrypted index and the trailer.
func (w *Writer) Close() (Summary, error) {
	if w.closed {
		return Summary{}, errors.New("segment: closed twice")
	}
	w.closed = true
	idx, err := json.Marshal(indexDoc{Entries: w.entries})
	if err != nil {
		return Summary{}, err
	}
	if len(idx) > MaxIndexBytes {
		return Summary{}, errors.New("segment: index exceeds its bound; seal smaller segments")
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return Summary{}, err
	}
	sealed := w.aead.Seal(nonce, nonce, idx, indexAAD(w.headerSum))
	indexOffset := w.offset
	if err := w.write(sealed); err != nil {
		return Summary{}, err
	}
	trailer := make([]byte, 0, trailerLen)
	trailer = binary.BigEndian.AppendUint64(trailer, uint64(indexOffset))
	trailer = binary.BigEndian.AppendUint64(trailer, uint64(len(sealed)))
	trailer = binary.BigEndian.AppendUint32(trailer, uint32(w.headerLen))
	trailer = binary.BigEndian.AppendUint32(trailer, uint32(len(w.entries)))
	trailer = append(trailer, tailMagic...)
	if err := w.write(trailer); err != nil {
		return Summary{}, err
	}
	return Summary{Size: w.offset, SHA256: hex.EncodeToString(w.whole.Sum(nil)), Entries: w.entries}, nil
}

// Expect is what a reader requires of a segment's header.
type Expect struct {
	SegmentID, Installation, Target, Class string
}

// Unwrapper unwraps a segment's payload key under its binding.
type Unwrapper func(ctx context.Context, w keys.WrappedKey, b keys.Binding) ([]byte, error)

// Segment is an opened, verified segment index.
type Segment struct {
	Header    Header
	ra        io.ReaderAt
	size      int64
	aead      cipher.AEAD
	headerSum [32]byte
	index     []Entry
	byName    map[string]int
	dataEnd   int64
}

func integrity(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrIntegrity, fmt.Sprintf(format, args...))
}

// Open reads and verifies a segment's header, trailer and index. It reads
// at most MaxHeaderBytes + MaxIndexBytes + a few bytes, whatever size
// claims.
func Open(ctx context.Context, ra io.ReaderAt, size int64, expect Expect, unwrap Unwrapper) (*Segment, error) {
	if size < prefixLen+trailerLen {
		return nil, integrity("object too small")
	}
	pre := make([]byte, prefixLen)
	if _, err := ra.ReadAt(pre, 0); err != nil {
		return nil, readErr("header", err)
	}
	if string(pre[:4]) != magic || pre[4] != version {
		return nil, integrity("not a DSA1 segment")
	}
	hlen := int64(binary.BigEndian.Uint32(pre[5:9]))
	if hlen <= 0 || hlen > MaxHeaderBytes || prefixLen+hlen+trailerLen > size {
		return nil, integrity("header length")
	}
	header := make([]byte, prefixLen+hlen)
	if _, err := ra.ReadAt(header, 0); err != nil {
		return nil, readErr("header", err)
	}
	var h Header
	dec := json.NewDecoder(bytes.NewReader(header[prefixLen:]))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil || h.Format != Format || h.FrameSize != FrameSize {
		return nil, integrity("header document")
	}
	if h.SegmentID != expect.SegmentID || h.Installation != expect.Installation || h.Target != expect.Target || h.Class != expect.Class {
		return nil, ErrBinding
	}
	trailer := make([]byte, trailerLen)
	if _, err := ra.ReadAt(trailer, size-trailerLen); err != nil {
		return nil, readErr("trailer", err)
	}
	if string(trailer[24:32]) != tailMagic {
		return nil, integrity("trailer marker")
	}
	idxOff := int64(binary.BigEndian.Uint64(trailer[0:8]))
	idxLen := int64(binary.BigEndian.Uint64(trailer[8:16]))
	count := int64(binary.BigEndian.Uint32(trailer[20:24]))
	if int64(binary.BigEndian.Uint32(trailer[16:20])) != hlen {
		return nil, integrity("trailer header length")
	}
	if idxOff < prefixLen+hlen || idxLen < 12+tagSize || idxLen > MaxIndexBytes+12+tagSize || idxOff+idxLen != size-trailerLen || count > MaxEntries {
		return nil, integrity("trailer bounds")
	}
	dek, err := unwrap(ctx, h.Key, h.Binding())
	if err != nil {
		return nil, err
	}
	aead, err := gcm(dek)
	if err != nil {
		return nil, integrity("payload key")
	}
	s := &Segment{Header: h, ra: ra, size: size, aead: aead, headerSum: sha256.Sum256(header), byName: map[string]int{}, dataEnd: idxOff}
	sealed := make([]byte, idxLen)
	if _, err := ra.ReadAt(sealed, idxOff); err != nil {
		return nil, readErr("index", err)
	}
	plain, err := aead.Open(nil, sealed[:12], sealed[12:], indexAAD(s.headerSum))
	if err != nil {
		return nil, integrity("index authentication")
	}
	var doc indexDoc
	if err := json.Unmarshal(plain, &doc); err != nil || int64(len(doc.Entries)) != count {
		return nil, integrity("index document")
	}
	next := int64(prefixLen + hlen)
	for i := range doc.Entries {
		e := &doc.Entries[i]
		e.index = i
		frames := (e.Size / FrameSize) + 1
		if e.Offset != next || e.Size < 0 || len(e.NoncePrefix) != 7 || e.Length != e.Size+frames*tagSize || e.Offset+e.Length > idxOff || len(e.SHA256) != 64 {
			return nil, integrity("index entry %d", i)
		}
		if _, dup := s.byName[e.name()]; dup {
			return nil, integrity("duplicate entry %s", e.name())
		}
		s.byName[e.name()] = i
		next = e.Offset + e.Length
	}
	if next != idxOff {
		return nil, integrity("entries do not cover the data region")
	}
	s.index = doc.Entries
	return s, nil
}

// Entries returns the verified index.
func (s *Segment) Entries() []Entry { return append([]Entry(nil), s.index...) }

// Find returns the entry of evidenceID/part.
func (s *Segment) Find(evidenceID, part string) (Entry, bool) {
	i, ok := s.byName[evidenceID+"/"+part]
	if !ok {
		return Entry{}, false
	}
	return s.index[i], true
}

// EntryReader streams one entry's plaintext, authenticating frame by frame
// and its SHA-256 and size at EOF. Read returns ErrIntegrity instead of
// io.EOF when the entry does not verify.
type EntryReader struct {
	s        *Segment
	e        Entry
	aad      []byte
	pos      int64 // ciphertext offset read so far, relative to the entry
	counter  uint32
	frame    []byte
	plain    []byte
	off      int
	digest   hash.Hash
	size     int64
	done     bool
	err      error
	verified bool
	src      io.Reader // sequential ciphertext source (OpenEntryStream)
}

// OpenEntry starts reading e.
func (s *Segment) OpenEntry(e Entry) (*EntryReader, error) {
	if e.index < 0 || e.index >= len(s.index) || s.index[e.index].name() != e.name() {
		return nil, errors.New("segment: entry is not in this segment")
	}
	e = s.index[e.index]
	return &EntryReader{s: s, e: e, aad: entryAAD(s.headerSum, e.index, e.name()), frame: make([]byte, FrameSize+tagSize), digest: sha256.New()}, nil
}

// OpenEntryStream is OpenEntry reading the entry's ciphertext from src,
// a stream of exactly bytes [e.Offset, e.Offset+e.Length) of the segment
// (for example one ranged read), instead of one read per frame. It
// verifies exactly as OpenEntry does.
func (s *Segment) OpenEntryStream(e Entry, src io.Reader) (*EntryReader, error) {
	r, err := s.OpenEntry(e)
	if err != nil {
		return nil, err
	}
	r.src = src
	return r, nil
}

func (r *EntryReader) next() {
	remaining := r.e.Length - r.pos
	n := int64(FrameSize + tagSize)
	if remaining < n {
		n = remaining
	}
	if n < tagSize {
		r.err = integrity("entry %s truncated", r.e.name())
		return
	}
	buf := r.frame[:n]
	var err error
	if r.src != nil {
		_, err = io.ReadFull(r.src, buf)
	} else {
		_, err = r.s.ra.ReadAt(buf, r.e.Offset+r.pos)
	}
	if err != nil {
		r.err = readErr("entry "+r.e.name(), err)
		return
	}
	last := r.pos+n == r.e.Length
	if !last && n != FrameSize+tagSize {
		r.err = integrity("entry %s frame size", r.e.name())
		return
	}
	plain, err := r.s.aead.Open(r.plain[:0], frameNonce(r.e.NoncePrefix, r.counter, last), buf, r.aad)
	if err != nil {
		r.err = integrity("entry %s frame %d authentication", r.e.name(), r.counter)
		return
	}
	r.pos += n
	r.counter++
	r.plain, r.off = plain, 0
	r.digest.Write(plain)
	r.size += int64(len(plain))
	if last {
		r.done = true
		if r.size != r.e.Size || subtle.ConstantTimeCompare([]byte(hex.EncodeToString(r.digest.Sum(nil))), []byte(r.e.SHA256)) != 1 {
			r.err = integrity("entry %s digest", r.e.name())
			return
		}
		r.verified = true
	}
}

// Read returns authenticated plaintext.
func (r *EntryReader) Read(p []byte) (int, error) {
	for r.off >= len(r.plain) {
		if r.err != nil {
			return 0, r.err
		}
		if r.done {
			return 0, io.EOF
		}
		r.next()
	}
	n := copy(p, r.plain[r.off:])
	r.off += n
	return n, nil
}

// Verified reports whether the whole entry was read and verified.
func (r *EntryReader) Verified() bool { return r.verified }
