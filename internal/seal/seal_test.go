package seal

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testKey(t *testing.T) *Key {
	t.Helper()
	path := filepath.Join(t.TempDir(), "k.key")
	if _, err := GenerateKeyFile(path, "test"); err != nil {
		t.Fatal(err)
	}
	k, err := LoadKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sealWith(t *testing.T, k *Key, context string, plain []byte, frame int) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := newWriter(&buf, k, context, frame)
	if err != nil {
		t.Fatal(err)
	}
	// Write in odd-sized chunks to exercise buffering.
	for rest := plain; len(rest) > 0; {
		n := 777
		if n > len(rest) {
			n = len(rest)
		}
		if _, err := w.Write(rest[:n]); err != nil {
			t.Fatal(err)
		}
		rest = rest[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(plain)
	if w.Digest() != hex.EncodeToString(sum[:]) || w.Size() != int64(len(plain)) {
		t.Fatal("writer digest/size mismatch")
	}
	return buf.Bytes()
}

func open(k *Key, context string, sealed []byte) ([]byte, error) {
	r, err := Open(bytes.NewReader(sealed), k, context)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestRoundTripSizes(t *testing.T) {
	k := testKey(t)
	const frame = 1024
	for _, size := range []int{0, 1, frame - 1, frame, frame + 1, 3 * frame, 3*frame + 17} {
		plain := make([]byte, size)
		rand.Read(plain)
		sealed := sealWith(t, k, "ctx", plain, frame)
		got, err := open(k, "ctx", sealed)
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("size %d: plaintext mismatch", size)
		}
		r, _ := Open(bytes.NewReader(sealed), k, "ctx")
		sum := sha256.Sum256(plain)
		if err := VerifyAll(r, io.Discard, hex.EncodeToString(sum[:]), int64(size)); err != nil {
			t.Fatalf("size %d verify: %v", size, err)
		}
	}
}

func TestCiphertextHidesPlaintext(t *testing.T) {
	k := testKey(t)
	marker := []byte("SECRET-MARKER-do-not-leak-0123456789")
	sealed := sealWith(t, k, "ctx", bytes.Repeat(marker, 100), 1024)
	if bytes.Contains(sealed, marker) || bytes.Contains(sealed, marker[:12]) {
		t.Fatal("plaintext visible in ciphertext")
	}
}

func TestTamperTruncationAndReordering(t *testing.T) {
	k := testKey(t)
	const frame = 1024
	plain := make([]byte, 4*frame+100)
	rand.Read(plain)
	sealed := sealWith(t, k, "ctx", plain, frame)
	headerLen := headerFixedSize + len("ctx")
	frameLen := frame + tagSize

	cases := map[string][]byte{}
	flip := func(i int) []byte {
		c := append([]byte{}, sealed...)
		c[i] ^= 0x01
		return c
	}
	cases["header frame size"] = flip(8)
	cases["header salt"] = flip(20)
	cases["header prefix"] = flip(95)
	cases["wrapped key"] = flip(50)
	cases["first frame body"] = flip(headerLen + 3)
	cases["last tag"] = flip(len(sealed) - 1)
	cases["truncated at frame boundary"] = append([]byte{}, sealed[:headerLen+2*frameLen]...)
	cases["truncated mid frame"] = append([]byte{}, sealed[:headerLen+2*frameLen+40]...)
	cases["header only"] = append([]byte{}, sealed[:headerLen]...)
	cases["appended bytes"] = append(append([]byte{}, sealed...), 0, 1, 2)
	swapped := append([]byte{}, sealed...)
	copy(swapped[headerLen:headerLen+frameLen], sealed[headerLen+frameLen:headerLen+2*frameLen])
	copy(swapped[headerLen+frameLen:headerLen+2*frameLen], sealed[headerLen:headerLen+frameLen])
	cases["reordered frames"] = swapped
	dup := append(append(append([]byte{}, sealed[:headerLen+frameLen]...), sealed[headerLen:headerLen+frameLen]...), sealed[headerLen+frameLen:]...)
	cases["duplicated frame"] = dup

	for name, c := range cases {
		got, err := open(k, "ctx", c)
		if err == nil {
			t.Errorf("%s: accepted (%d bytes)", name, len(got))
		}
	}

	// A frame from another blob under the same master key fails (different
	// per-blob data key and header binding).
	other := sealWith(t, k, "ctx", plain, frame)
	spliced := append([]byte{}, sealed...)
	copy(spliced[headerLen:headerLen+frameLen], other[headerLen:headerLen+frameLen])
	if _, err := open(k, "ctx", spliced); !errors.Is(err, ErrTampered) {
		t.Fatalf("spliced frame: %v", err)
	}
}

func TestWrongKeyAndContext(t *testing.T) {
	k := testKey(t)
	other := testKey(t)
	sealed := sealWith(t, k, "platform/request_body/ev1_a", []byte("payload"), 1024)
	if _, err := open(other, "platform/request_body/ev1_a", sealed); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("wrong key: %v", err)
	}
	if _, err := open(k, "platform/request_body/ev1_b", sealed); !errors.Is(err, ErrContext) {
		t.Fatalf("wrong context: %v", err)
	}
	// Forge the key ID in the header to match another key: unwrap fails.
	forged := append([]byte{}, sealed...)
	id, _ := hex.DecodeString(other.ID())
	copy(forged[10:18], id)
	if _, err := open(other, "platform/request_body/ev1_a", forged); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("forged key id: %v", err)
	}
	if _, err := open(k, "x", []byte("not a blob")); !errors.Is(err, ErrFormat) {
		t.Fatalf("garbage: %v", err)
	}
}

func TestDigestMismatchDetected(t *testing.T) {
	k := testKey(t)
	sealed := sealWith(t, k, "c", []byte("abc"), 1024)
	r, _ := Open(bytes.NewReader(sealed), k, "c")
	if err := VerifyAll(r, io.Discard, strings.Repeat("0", 64), 3); !errors.Is(err, ErrDigest) {
		t.Fatalf("digest mismatch not detected: %v", err)
	}
}

func TestKeyFilePermissionsAndIntegrity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "p.key")
	if _, err := GenerateKeyFile(path, "test"); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %v", info.Mode().Perm())
	}
	if _, err := GenerateKeyFile(path, "test"); err == nil {
		t.Fatal("existing key file overwritten")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyFile(path); !errors.Is(err, ErrKeyPermissions) {
		t.Fatalf("world-readable key accepted: %v", err)
	}
	os.Chmod(path, 0o600)
	data, _ := os.ReadFile(path)
	tampered := strings.Replace(string(data), `"key_id":"`, `"key_id":"00`, 1)
	bad := filepath.Join(dir, "bad.key")
	os.WriteFile(bad, []byte(tampered), 0o600)
	if _, err := LoadKeyFile(bad); err == nil {
		t.Fatal("key_id mismatch accepted")
	}
	private := filepath.Join(dir, "private")
	os.Mkdir(private, 0o700)
	if err := CheckPrivateDir(private); err != nil {
		t.Fatalf("0700 directory rejected: %v", err)
	}
	open := filepath.Join(dir, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivateDir(open); err == nil {
		t.Fatal("group/other-accessible directory accepted")
	}
}

func TestSubkeysAreIndependent(t *testing.T) {
	k := testKey(t)
	seen := map[string]bool{}
	for _, p := range []string{PurposeWrap, PurposeMAC, PurposeHandle, PurposeProbe} {
		s := hex.EncodeToString(k.Subkey(p))
		if seen[s] {
			t.Fatal("subkeys collide")
		}
		seen[s] = true
	}
}

// patternReader produces n deterministic bytes without allocating them.
type patternReader struct{ remaining int64 }

func (p *patternReader) Read(b []byte) (int, error) {
	if p.remaining == 0 {
		return 0, io.EOF
	}
	if int64(len(b)) > p.remaining {
		b = b[:p.remaining]
	}
	for i := range b {
		b[i] = byte(i * 31)
	}
	p.remaining -= int64(len(b))
	return len(b), nil
}

// TestLargeStreamBoundedMemory seals and opens 256 MiB through files while
// sampling the live heap; neither direction may buffer the payload.
func TestLargeStreamBoundedMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("large stream")
	}
	k := testKey(t)
	const size = 256 << 20
	path := filepath.Join(t.TempDir(), "big.ssb")
	f, _ := os.Create(path)
	var peak atomic.Uint64
	stop := make(chan struct{})
	go func() {
		var ms runtime.MemStats
		for {
			select {
			case <-stop:
				return
			default:
			}
			runtime.ReadMemStats(&ms)
			if ms.HeapInuse > peak.Load() {
				peak.Store(ms.HeapInuse)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	w, err := NewWriter(f, k, "big")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(w, &patternReader{remaining: size}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	digest := w.Digest()
	rf, _ := os.Open(path)
	r, err := Open(rf, k, "big")
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAll(r, io.Discard, digest, size); err != nil {
		t.Fatal(err)
	}
	rf.Close()
	close(stop)
	growth := int64(peak.Load()) - int64(base.HeapInuse)
	t.Logf("256 MiB sealed+verified; peak heap growth %.1f MiB", float64(growth)/(1<<20))
	if growth > 32<<20 {
		t.Fatalf("heap grew %d bytes for a %d byte stream", growth, size)
	}
}

// FuzzOpenAcceptsOnlyAuthenticCiphertext mutates a sealed value. Opening
// must never panic, and the only input that may open is the authentic
// ciphertext itself, yielding its exact plaintext.
func FuzzOpenAcceptsOnlyAuthenticCiphertext(f *testing.F) {
	path := filepath.Join(f.TempDir(), "k.key")
	if _, err := GenerateKeyFile(path, "test"); err != nil {
		f.Fatal(err)
	}
	k, err := LoadKeyFile(path)
	if err != nil {
		f.Fatal(err)
	}
	plain := bytes.Repeat([]byte("synthetic evidence "), 9000) // spans several frames
	authentic, err := SealBytes(k, "fuzz-context", plain)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(authentic)
	f.Add(authentic[:len(authentic)/2])
	f.Add(append(append([]byte{}, authentic...), 0))
	f.Add([]byte("SSB1"))
	f.Fuzz(func(t *testing.T, sealed []byte) {
		out, err := OpenBytes(k, "fuzz-context", sealed, int64(len(plain)))
		if err != nil {
			return
		}
		if !bytes.Equal(sealed, authentic) || !bytes.Equal(out, plain) {
			t.Fatalf("non-authentic input opened (%d bytes in, %d out)", len(sealed), len(out))
		}
	})
}
