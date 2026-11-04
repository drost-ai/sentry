package seal

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
)

// Sealed blob format "SSB1" (all integers big-endian):
//
//	offset size field
//	0      4    magic "SSB1"
//	4      1    version (1)
//	5      1    suite (1 = AES-256-GCM STREAM, 96-bit nonces)
//	6      4    plaintext frame size F (1 KiB .. 1 MiB)
//	10     8    master key ID
//	18     16   random blob salt
//	34     12   wrap nonce (random)
//	46     48   data key (32 bytes) sealed with AES-256-GCM under the HKDF
//	            wrap subkey; AAD = "SSB1-wrap" || key ID || salt || context
//	94     7    random frame nonce prefix
//	101    2    context length n (<= 1024)
//	103    n    context: caller-chosen binding such as
//	            "platform/request_body/ev1_..."; checked on open
//	then frames: each plaintext frame of F bytes (the last may be shorter,
//	including empty) sealed with the per-blob data key, nonce =
//	prefix || uint32 frame counter || last-frame flag (0x00/0x01),
//	AAD = SHA-256(header bytes).
//
// The data key is random per blob, so frame nonces never repeat under a key.
// Reordering, duplication and truncation (including at a frame boundary) fail
// authentication because the counter and last-frame flag are in the nonce.
const (
	magic            = "SSB1"
	formatVersion    = 1
	suiteAESGCM      = 1
	headerFixedSize  = 103
	wrappedKeySize   = 48
	DefaultFrameSize = 64 << 10
	maxContext       = 1024
	tagSize          = 16
)

// Errors returned by Open and the reader.
var (
	ErrFormat    = errors.New("sealed blob: unrecognized or malformed header")
	ErrWrongKey  = errors.New("sealed blob: data key cannot be unwrapped with this key")
	ErrContext   = errors.New("sealed blob: context binding does not match")
	ErrTampered  = errors.New("sealed blob: authentication failed (tampered, reordered or truncated)")
	ErrTruncated = errors.New("sealed blob: missing final frame")
	ErrDigest    = errors.New("sealed blob: plaintext digest or size does not match the expected value")
)

// Writer encrypts a plaintext stream into the SSB1 format with bounded
// memory (two frame buffers).
type Writer struct {
	w         io.Writer
	aead      cipher.AEAD
	prefix    [7]byte
	headerSum [32]byte
	frameSize int
	buf       []byte
	out       []byte
	counter   uint32
	digest    hash.Hash
	size      int64
	closed    bool
	err       error
}

// NewWriter writes a header to w and returns a Writer for the plaintext.
func NewWriter(w io.Writer, key *Key, context string) (*Writer, error) {
	return newWriter(w, key, context, DefaultFrameSize)
}

func newWriter(w io.Writer, key *Key, context string, frameSize int) (*Writer, error) {
	if len(context) > maxContext {
		return nil, errors.New("sealed blob: context too long")
	}
	if frameSize < 1<<10 || frameSize > 1<<20 {
		return nil, errors.New("sealed blob: invalid frame size")
	}
	var dataKey [32]byte
	var salt [16]byte
	var wrapNonce [12]byte
	var prefix [7]byte
	for _, b := range [][]byte{dataKey[:], salt[:], wrapNonce[:], prefix[:]} {
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
	}
	keyIDBytes, err := hex.DecodeString(key.ID())
	if err != nil || len(keyIDBytes) != 8 {
		return nil, errors.New("sealed blob: invalid key ID")
	}
	wrapAEAD, err := gcm(key.wrap)
	if err != nil {
		return nil, err
	}
	wrapped := wrapAEAD.Seal(nil, wrapNonce[:], dataKey[:], wrapAAD(keyIDBytes, salt[:], context))
	header := make([]byte, 0, headerFixedSize+len(context))
	header = append(header, magic...)
	header = append(header, formatVersion, suiteAESGCM)
	header = binary.BigEndian.AppendUint32(header, uint32(frameSize))
	header = append(header, keyIDBytes...)
	header = append(header, salt[:]...)
	header = append(header, wrapNonce[:]...)
	header = append(header, wrapped...)
	header = append(header, prefix[:]...)
	header = binary.BigEndian.AppendUint16(header, uint16(len(context)))
	header = append(header, context...)
	if _, err := w.Write(header); err != nil {
		return nil, err
	}
	aead, err := gcm(dataKey[:])
	if err != nil {
		return nil, err
	}
	return &Writer{
		w: w, aead: aead, prefix: prefix, headerSum: sha256.Sum256(header), frameSize: frameSize,
		// Grow for bytes actually supplied. Small values keep the identical
		// wire frame size without allocating two maximum-sized frames.
		digest: sha256.New(),
	}, nil
}

// Write buffers and seals full frames.
func (w *Writer) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("sealed blob: write after close")
	}
	if w.err != nil {
		return 0, w.err
	}
	written := 0
	for len(p) > 0 {
		n := w.frameSize - len(w.buf)
		if n > len(p) {
			n = len(p)
		}
		w.buf = append(w.buf, p[:n]...)
		w.digest.Write(p[:n])
		w.size += int64(n)
		written += n
		p = p[n:]
		// Flush only when another byte arrives, so the final frame is
		// always written by Close with the last-frame flag.
		if len(w.buf) == w.frameSize && len(p) > 0 {
			if err := w.flush(false); err != nil {
				w.err = err
				return written, err
			}
		}
	}
	return written, nil
}

func (w *Writer) flush(last bool) error {
	nonce := frameNonce(w.prefix, w.counter, last)
	w.out = w.aead.Seal(w.out[:0], nonce[:], w.buf, w.headerSum[:])
	if _, err := w.w.Write(w.out); err != nil {
		return err
	}
	w.buf = w.buf[:0]
	if w.counter == ^uint32(0) {
		return errors.New("sealed blob: frame counter exhausted")
	}
	w.counter++
	return nil
}

// Close seals the final frame. It does not close the underlying writer.
func (w *Writer) Close() error {
	if w.closed {
		return w.err
	}
	w.closed = true
	if w.err != nil {
		return w.err
	}
	// Whatever is buffered (0..F bytes) is the final frame.
	w.err = w.flush(true)
	return w.err
}

// Digest returns the SHA-256 of all plaintext written (valid after Close).
func (w *Writer) Digest() string { return hex.EncodeToString(w.digest.Sum(nil)) }

// Size returns the plaintext byte count written.
func (w *Writer) Size() int64 { return w.size }

// Header describes an opened blob.
type Header struct {
	KeyID     string
	Context   string
	FrameSize int
}

// Reader decrypts and authenticates an SSB1 stream. Plaintext is released
// only after its frame authenticates; the final-frame check happens at EOF.
type Reader struct {
	r         *bufio.Reader
	aead      cipher.AEAD
	prefix    [7]byte
	headerSum [32]byte
	frameSize int
	frame     []byte
	plainBuf  []byte
	plain     []byte
	pos       int
	counter   uint32
	done      bool
	err       error
	digest    hash.Hash
	size      int64
	Header    Header
}

// Open reads and authenticates the header of r. expectedContext must equal
// the context the blob was sealed with.
func Open(r io.Reader, key *Key, expectedContext string) (*Reader, error) {
	return openSized(r, key, expectedContext, -1)
}

// sealedSize is exact only for the in-memory caller. It bounds a final
// short frame's allocation, never changes frame boundaries on the wire.
func openSized(r io.Reader, key *Key, expectedContext string, sealedSize int64) (*Reader, error) {
	// ReadFull transfers large frames directly; lookahead needs one byte.
	br := bufio.NewReaderSize(r, 4096)
	fixed := make([]byte, headerFixedSize)
	if _, err := io.ReadFull(br, fixed); err != nil {
		return nil, ErrFormat
	}
	if string(fixed[0:4]) != magic || fixed[4] != formatVersion || fixed[5] != suiteAESGCM {
		return nil, ErrFormat
	}
	frameSize := int(binary.BigEndian.Uint32(fixed[6:10]))
	if frameSize < 1<<10 || frameSize > 1<<20 {
		return nil, ErrFormat
	}
	ctxLen := int(binary.BigEndian.Uint16(fixed[101:103]))
	if ctxLen > maxContext {
		return nil, ErrFormat
	}
	context := make([]byte, ctxLen)
	if _, err := io.ReadFull(br, context); err != nil {
		return nil, ErrFormat
	}
	keyIDBytes := fixed[10:18]
	if hex.EncodeToString(keyIDBytes) != key.ID() {
		return nil, ErrWrongKey
	}
	if subtle.ConstantTimeCompare(context, []byte(expectedContext)) != 1 {
		return nil, ErrContext
	}
	wrapAEAD, err := gcm(key.wrap)
	if err != nil {
		return nil, err
	}
	dataKey, err := wrapAEAD.Open(nil, fixed[34:46], fixed[46:46+wrappedKeySize], wrapAAD(keyIDBytes, fixed[18:34], string(context)))
	if err != nil {
		return nil, ErrWrongKey
	}
	aead, err := gcm(dataKey)
	if err != nil {
		return nil, err
	}
	var prefix [7]byte
	copy(prefix[:], fixed[94:101])
	header := append(fixed, context...)
	frameBytes := frameSize + tagSize
	if sealedSize >= 0 {
		remaining := sealedSize - int64(headerFixedSize+ctxLen)
		if remaining < int64(tagSize) {
			return nil, ErrTruncated
		}
		if remaining < int64(frameBytes) {
			frameBytes = int(remaining)
		}
	}
	return &Reader{
		r: br, aead: aead, prefix: prefix, headerSum: sha256.Sum256(header), frameSize: frameSize,
		frame: make([]byte, frameBytes), digest: sha256.New(),
		Header: Header{KeyID: key.ID(), Context: string(context), FrameSize: frameSize},
	}, nil
}

// Read returns authenticated plaintext.
func (r *Reader) Read(p []byte) (int, error) {
	for r.pos >= len(r.plain) {
		if r.err != nil {
			return 0, r.err
		}
		if r.done {
			return 0, io.EOF
		}
		r.next()
	}
	n := copy(p, r.plain[r.pos:])
	r.pos += n
	return n, nil
}

func (r *Reader) next() {
	n, err := io.ReadFull(r.r, r.frame)
	switch {
	case err == io.EOF:
		r.err = ErrTruncated
		return
	case err == io.ErrUnexpectedEOF:
		// A short frame can only be the final frame.
	case err != nil:
		r.err = err
		return
	}
	if n < tagSize {
		r.err = ErrTampered
		return
	}
	last := n < len(r.frame)
	if !last {
		if _, peekErr := r.r.Peek(1); peekErr == io.EOF {
			last = true
		} else if peekErr != nil {
			r.err = peekErr
			return
		}
	}
	nonce := frameNonce(r.prefix, r.counter, last)
	plain, openErr := r.aead.Open(r.plainBuf[:0], nonce[:], r.frame[:n], r.headerSum[:])
	if openErr != nil {
		// Tampered, reordered, or truncated at a frame boundary (a non-final
		// frame presented as final).
		r.err = ErrTampered
		return
	}
	r.digest.Write(plain)
	r.size += int64(len(plain))
	r.plainBuf = plain[:0]
	r.plain = plain
	r.pos = 0
	r.counter++
	if last {
		r.done = true
	}
}

// Digest returns the SHA-256 of plaintext read so far.
func (r *Reader) Digest() string { return hex.EncodeToString(r.digest.Sum(nil)) }

// Size returns the plaintext bytes read so far.
func (r *Reader) Size() int64 { return r.size }

// VerifyAll drains r into w and checks the plaintext digest and size against
// the expected values. Pass io.Discard to verify without output.
func VerifyAll(r *Reader, w io.Writer, expectedSHA256 string, expectedSize int64) error {
	if _, err := io.Copy(w, r); err != nil {
		return err
	}
	if r.Size() != expectedSize || subtle.ConstantTimeCompare([]byte(r.Digest()), []byte(expectedSHA256)) != 1 {
		return ErrDigest
	}
	return nil
}

// HasHeader reports whether b begins with the sealed-blob magic. It does not
// authenticate anything; format upgrades use it to tell sealed values from
// legacy plaintext by structure.
func HasHeader(b []byte) bool { return len(b) >= len(magic) && string(b[:len(magic)]) == magic }

// SealBytes seals a small in-memory value in the SSB1 format.
func SealBytes(key *Key, context string, plaintext []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := NewWriter(&buf, key, context)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// OpenBytes opens a value sealed by SealBytes, bounding the plaintext size.
func OpenBytes(key *Key, context string, sealed []byte, maxPlaintext int64) ([]byte, error) {
	if maxPlaintext < 0 || maxPlaintext == math.MaxInt64 {
		return nil, errors.New("sealed value limit is out of range")
	}
	r, err := openSized(bytes.NewReader(sealed), key, context, int64(len(sealed)))
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(io.LimitReader(r, maxPlaintext+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > maxPlaintext {
		return nil, fmt.Errorf("sealed value exceeds %d bytes", maxPlaintext)
	}
	return out, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func wrapAAD(keyID, salt []byte, context string) []byte {
	aad := append([]byte("SSB1-wrap"), keyID...)
	aad = append(aad, salt...)
	return append(aad, context...)
}

func frameNonce(prefix [7]byte, counter uint32, last bool) [12]byte {
	var nonce [12]byte
	copy(nonce[:7], prefix[:])
	binary.BigEndian.PutUint32(nonce[7:11], counter)
	if last {
		nonce[11] = 1
	}
	return nonce
}
