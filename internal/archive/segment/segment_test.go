package segment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/keys"
)

var ctx = context.Background()

func ring(t testing.TB) *keys.Local {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ring")
	if _, err := keys.AddLocalKey(dir); err != nil {
		t.Fatal(err)
	}
	l, err := keys.OpenLocal(dir)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func header(id string) Header {
	return Header{SegmentID: id, Installation: "inst", Target: "demo-web", Class: "routine", CreatedAt: time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC)}
}

func expect(id string) Expect {
	return Expect{SegmentID: id, Installation: "inst", Target: "demo-web", Class: "routine"}
}

type part struct {
	evidence, part string
	data           []byte
}

// build writes a segment and returns its bytes and summary.
func build(t testing.TB, p keys.Provider, id string, parts []part) ([]byte, Summary) {
	t.Helper()
	h := header(id)
	dek, wrapped, err := p.GenerateDataKey(ctx, h.Binding())
	if err != nil {
		t.Fatal(err)
	}
	h.Key = wrapped
	var buf bytes.Buffer
	w, err := NewWriter(&buf, h, dek)
	if err != nil {
		t.Fatal(err)
	}
	for _, pt := range parts {
		if _, err := w.Add(pt.evidence, pt.part, bytes.NewReader(pt.data)); err != nil {
			t.Fatal(err)
		}
	}
	sum, err := w.Close()
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), sum
}

func readEntry(s *Segment, e Entry) ([]byte, error) {
	r, err := s.OpenEntry(e)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func TestRoundTripAndIndexedRetrieval(t *testing.T) {
	p := ring(t)
	big := bytes.Repeat([]byte("0123456789abcdef"), 3*FrameSize/16+5) // three full frames and a tail
	exact := bytes.Repeat([]byte{7}, FrameSize)
	parts := []part{
		{"ev1_" + fmt.Sprintf("%032x", 1), "envelope", []byte(`{"uri":"/private?token=x"}`)},
		{"ev1_" + fmt.Sprintf("%032x", 1), "request_body", big},
		{"ev1_" + fmt.Sprintf("%032x", 2), "envelope", []byte(`{}`)},
		{"ev1_" + fmt.Sprintf("%032x", 2), "response_body", nil},
		{"ev1_" + fmt.Sprintf("%032x", 3), "response_body", exact},
	}
	data, sum := build(t, p, "sg_aaaaaaaaaaaaaaaaaaaaaaaaaa", parts)
	if sum.Size != int64(len(data)) || sum.SHA256 != sha(data) || len(sum.Entries) != len(parts) {
		t.Fatalf("summary %+v", sum)
	}
	if bytes.Contains(data, []byte("/private?token=x")) {
		t.Fatal("plaintext in the segment")
	}
	s, err := Open(ctx, bytes.NewReader(data), int64(len(data)), expect("sg_aaaaaaaaaaaaaaaaaaaaaaaaaa"), p.Unwrap)
	if err != nil {
		t.Fatal(err)
	}
	for _, pt := range parts {
		e, ok := s.Find(pt.evidence, pt.part)
		if !ok || e.SHA256 != sha(pt.data) || e.Size != int64(len(pt.data)) {
			t.Fatalf("entry %s/%s: %+v %v", pt.evidence, pt.part, e, ok)
		}
		got, err := readEntry(s, e)
		if err != nil || !bytes.Equal(got, pt.data) {
			t.Fatalf("entry %s/%s read: %v (%d bytes)", pt.evidence, pt.part, err, len(got))
		}
	}
	if _, ok := s.Find("ev1_"+fmt.Sprintf("%032x", 9), "envelope"); ok {
		t.Fatal("absent entry found")
	}
}

// countingReaderAt records how many bytes a retrieval reads.
type countingReaderAt struct {
	r     io.ReaderAt
	bytes int64
}

func (c *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	c.bytes += int64(len(p))
	return c.r.ReadAt(p, off)
}

// Retrieval of one small entry reads the header, trailer, index and that
// entry only, not the rest of a large segment; a large entry streams with
// bounded memory.
func TestBoundedRetrieval(t *testing.T) {
	p := ring(t)
	f, err := os.Create(filepath.Join(t.TempDir(), "seg"))
	if err != nil {
		t.Fatal(err)
	}
	h := header("sg_bbbbbbbbbbbbbbbbbbbbbbbbbb")
	dek, wrapped, _ := p.GenerateDataKey(ctx, h.Binding())
	h.Key = wrapped
	w, _ := NewWriter(f, h, dek)
	const bigSize = 96 << 20
	if _, err := w.Add("ev1_"+fmt.Sprintf("%032x", 1), "request_body", io.LimitReader(zeros{}, bigSize)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Add("ev1_"+fmt.Sprintf("%032x", 2), "envelope", bytes.NewReader([]byte("small"))); err != nil {
		t.Fatal(err)
	}
	sum, err := w.Close()
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	f, _ = os.Open(f.Name())
	defer f.Close()
	cr := &countingReaderAt{r: f}
	s, err := Open(ctx, cr, sum.Size, expect(h.SegmentID), p.Unwrap)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := s.Find("ev1_"+fmt.Sprintf("%032x", 2), "envelope")
	if got, err := readEntry(s, e); err != nil || string(got) != "small" {
		t.Fatal(err)
	}
	if cr.bytes > 128<<10 {
		t.Fatalf("one small entry read %d bytes of a %d-byte segment", cr.bytes, sum.Size)
	}
	big, _ := s.Find("ev1_"+fmt.Sprintf("%032x", 1), "request_body")
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	r, _ := s.OpenEntry(big)
	n, err := io.Copy(io.Discard, r)
	runtime.ReadMemStats(&after)
	if err != nil || n != bigSize || !r.Verified() {
		t.Fatalf("big entry: %d %v", n, err)
	}
	if grew := int64(after.HeapInuse) - int64(before.HeapInuse); grew > 4<<20 {
		t.Fatalf("streaming %d MiB grew the heap by %d bytes", bigSize>>20, grew)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// E03-A15: every corruption, truncation, swap or context change fails
// verification; nothing unverified is returned as complete.
func TestTamperingFailsVerification(t *testing.T) {
	p := ring(t)
	id := "sg_cccccccccccccccccccccccccc"
	parts := []part{
		{"ev1_" + fmt.Sprintf("%032x", 1), "request_body", bytes.Repeat([]byte("A"), FrameSize+100)},
		{"ev1_" + fmt.Sprintf("%032x", 2), "request_body", bytes.Repeat([]byte("B"), FrameSize+100)},
	}
	data, sum := build(t, p, id, parts)
	open := func(d []byte, ex Expect) (*Segment, error) {
		return Open(ctx, bytes.NewReader(d), int64(len(d)), ex, p.Unwrap)
	}
	readAll := func(d []byte) error {
		s, err := open(d, expect(id))
		if err != nil {
			return err
		}
		for _, e := range s.Entries() {
			if _, err := readEntry(s, e); err != nil {
				return err
			}
		}
		return nil
	}
	if err := readAll(data); err != nil {
		t.Fatal(err)
	}
	mut := func(f func(b []byte) []byte) []byte { return f(append([]byte(nil), data...)) }
	e0, e1 := sum.Entries[0], sum.Entries[1]
	cases := map[string][]byte{
		"header byte":          mut(func(b []byte) []byte { b[20] ^= 1; return b }),
		"entry ciphertext bit": mut(func(b []byte) []byte { b[e0.Offset+10] ^= 1; return b }),
		"last frame tag":       mut(func(b []byte) []byte { b[e0.Offset+e0.Length-1] ^= 1; return b }),
		"index bit":            mut(func(b []byte) []byte { b[len(b)-trailerLen-5] ^= 1; return b }),
		"truncated object":     data[:len(data)-1],
		"trailer magic":        mut(func(b []byte) []byte { b[len(b)-1] = 'X'; return b }),
		"trailer index offset": mut(func(b []byte) []byte { binary.BigEndian.PutUint64(b[len(b)-trailerLen:], 9); return b }),
		"swapped entries": mut(func(b []byte) []byte {
			// Same lengths: swap the two entries' ciphertexts.
			c0 := append([]byte(nil), b[e0.Offset:e0.Offset+e0.Length]...)
			copy(b[e0.Offset:], b[e1.Offset:e1.Offset+e1.Length])
			copy(b[e1.Offset:], c0)
			return b
		}),
		"swapped frames within an entry": mut(func(b []byte) []byte {
			f0 := append([]byte(nil), b[e0.Offset:e0.Offset+FrameSize+tagSize]...)
			copy(b[e0.Offset:], b[e1.Offset:e1.Offset+FrameSize+tagSize])
			copy(b[e1.Offset:], f0)
			return b
		}),
		"empty": {},
	}
	for name, d := range cases {
		if err := readAll(d); err == nil {
			t.Errorf("%s: accepted", name)
		} else if !errors.Is(err, ErrIntegrity) && !errors.Is(err, keys.ErrMismatch) {
			t.Errorf("%s: %v (not an integrity error)", name, err)
		}
	}
	// The segment opened as another segment, target or installation: the
	// header names it, so it is refused before any key is unwrapped; a
	// header rewritten to another binding fails key unwrapping.
	for name, ex := range map[string]Expect{
		"other segment":      {SegmentID: "sg_dddddddddddddddddddddddddd", Installation: "inst", Target: "demo-web", Class: "routine"},
		"other target":       {SegmentID: id, Installation: "inst", Target: "other-web", Class: "routine"},
		"other installation": {SegmentID: id, Installation: "other", Target: "demo-web", Class: "routine"},
		"other class":        {SegmentID: id, Installation: "inst", Target: "demo-web", Class: "preserved"},
	} {
		if _, err := open(data, ex); !errors.Is(err, ErrBinding) {
			t.Errorf("%s: %v", name, err)
		}
	}
	retargeted := bytes.Replace(data, []byte(`"target":"demo-web"`), []byte(`"target":"othr-web"`), 1)
	if _, err := open(retargeted, Expect{SegmentID: id, Installation: "inst", Target: "othr-web", Class: "routine"}); !errors.Is(err, keys.ErrMismatch) {
		t.Errorf("rewritten header binding: %v", err)
	}
}

// E03-A16: the local ring rotates (old units stay readable, new ones use
// the new version), a missing version is unavailable (not a fallback), and
// the cache never returns a key for another binding.
func TestLocalKeyRotationAndCache(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ring")
	keys.AddLocalKey(dir)
	old, _ := keys.OpenLocal(dir)
	data, _ := build(t, old, "sg_eeeeeeeeeeeeeeeeeeeeeeeeee", []part{{"ev1_" + fmt.Sprintf("%032x", 1), "envelope", []byte("v1")}})
	if v, _ := keys.AddLocalKey(dir); v != "2" {
		t.Fatalf("rotation created version %q", v)
	}
	rotated, _ := keys.OpenLocal(dir)
	_, w, _ := rotated.GenerateDataKey(ctx, header("sg_x").Binding())
	if w.Version != "2" {
		t.Fatalf("new units use version %q", w.Version)
	}
	cache := keys.NewCache(rotated, 2, time.Minute)
	s, err := Open(ctx, bytes.NewReader(data), int64(len(data)), expect("sg_eeeeeeeeeeeeeeeeeeeeeeeeee"), cache.Unwrap)
	if err != nil {
		t.Fatalf("old unit after rotation: %v", err)
	}
	e := s.Entries()[0]
	if got, err := readEntry(s, e); err != nil || string(got) != "v1" {
		t.Fatal(err)
	}
	Open(ctx, bytes.NewReader(data), int64(len(data)), expect("sg_eeeeeeeeeeeeeeeeeeeeeeeeee"), cache.Unwrap)
	if hits, misses, size := cache.Stats(); hits != 1 || misses != 1 || size != 1 {
		t.Fatalf("cache %d hits %d misses %d entries", hits, misses, size)
	}
	// Same wrapped key, another binding: not served from the cache.
	h := header("sg_eeeeeeeeeeeeeeeeeeeeeeeeee")
	sNew, _ := Open(ctx, bytes.NewReader(data), int64(len(data)), expect("sg_eeeeeeeeeeeeeeeeeeeeeeeeee"), cache.Unwrap)
	other := h.Binding()
	other.Target = "other-web"
	if _, err := cache.Unwrap(ctx, sNew.Header.Key, other); !errors.Is(err, keys.ErrMismatch) {
		t.Fatalf("cached key served for another binding: %v", err)
	}
	// Remove version 1: its units are key-unavailable, never re-wrapped or
	// read with version 2.
	os.Remove(filepath.Join(dir, "archive-1.key"))
	only2, _ := keys.OpenLocal(dir)
	if _, err := Open(ctx, bytes.NewReader(data), int64(len(data)), expect("sg_eeeeeeeeeeeeeeeeeeeeeeeeee"), only2.Unwrap); !keys.IsUnavailable(err) {
		t.Fatalf("unit of a removed version: %v", err)
	}
}

// FuzzOpenSegment: arbitrary and mutated segments never panic, never read
// beyond the format's bounds and never yield an unverified entry.
func FuzzOpenSegment(f *testing.F) {
	p := ring(f)
	data, sum := build(f, p, "sg_ffffffffffffffffffffffffff", []part{
		{"ev1_" + fmt.Sprintf("%032x", 1), "envelope", []byte(`{"a":1}`)},
		{"ev1_" + fmt.Sprintf("%032x", 1), "request_body", bytes.Repeat([]byte("x"), FrameSize+3)},
	})
	f.Add(data)
	f.Add(data[:len(data)/2])
	f.Add([]byte("DSA1"))
	f.Add(append([]byte("DSA1\x01\x00\x00\x00\x02{}"), make([]byte, 40)...))
	_ = sum
	f.Fuzz(func(t *testing.T, d []byte) {
		cr := &countingReaderAt{r: bytes.NewReader(d)}
		s, err := Open(ctx, cr, int64(len(d)), expect("sg_ffffffffffffffffffffffffff"), p.Unwrap)
		if cr.bytes > MaxHeaderBytes+MaxIndexBytes+1024 {
			t.Fatalf("read %d bytes while opening", cr.bytes)
		}
		if err != nil {
			return
		}
		for _, e := range s.Entries() {
			r, err := s.OpenEntry(e)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if err == nil && (!r.Verified() || sha(got) != e.SHA256) {
				t.Fatal("unverified entry returned as complete")
			}
		}
	})
}
