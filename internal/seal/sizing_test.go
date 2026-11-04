package seal

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"testing"
)

func TestSmallValuesDoNotAllocateFullStreamFrames(t *testing.T) {
	key := testKey(t)
	plain := bytes.Repeat([]byte("x"), 256)
	sealed, err := SealBytes(key, "small", plain)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(sealed[6:10]) != DefaultFrameSize {
		t.Fatal("wire framing changed")
	}
	for _, mode := range []string{"seal", "open"} {
		result := testing.Benchmark(func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				var err error
				if mode == "seal" {
					_, err = SealBytes(key, "small", plain)
				} else {
					_, err = OpenBytes(key, "small", sealed, 256)
				}
				if err != nil {
					b.Fatal(err)
				}
			}
		})
		t.Logf("%s: %d allocated bytes/value", mode, result.AllocedBytesPerOp())
		if result.AllocedBytesPerOp() > 32<<10 {
			t.Errorf("%s of a 256-byte value still allocates stream-sized buffers: %d", mode, result.AllocedBytesPerOp())
		}
	}
}

func TestSizedAndStreamingReadersAgreeAtFrameBoundaries(t *testing.T) {
	key := testKey(t)
	for _, frame := range []int{1024, DefaultFrameSize, 1 << 20} {
		for _, n := range []int{0, 1, frame - 1, frame, frame + 1, 2 * frame} {
			plain := bytes.Repeat([]byte{0x47}, n)
			sealed := sealWith(t, key, "boundary", plain, frame)
			direct, err := OpenBytes(key, "boundary", sealed, int64(n))
			if err != nil || !bytes.Equal(direct, plain) {
				t.Fatalf("sized reader frame=%d n=%d: %v", frame, n, err)
			}
			stream, err := Open(bytes.NewReader(sealed), key, "boundary")
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(stream)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("stream reader frame=%d n=%d: %v", frame, n, err)
			}
			for _, cut := range []int{len(sealed) - 1, headerFixedSize + len("boundary"), len(sealed) / 2} {
				if _, err := OpenBytes(key, "boundary", sealed[:cut], int64(n)); err == nil {
					t.Fatalf("truncation accepted frame=%d n=%d cut=%d", frame, n, cut)
				}
			}
		}
	}
}

func TestOpenBytesRefusesOverflowingLimitBeforeReturningPlaintext(t *testing.T) {
	key := testKey(t)
	sealed, err := SealBytes(key, "limit", []byte("must authenticate"))
	if err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int64{-1, math.MaxInt64} {
		if out, err := OpenBytes(key, "limit", sealed, limit); err == nil || out != nil {
			t.Fatalf("limit %d returned unverified plaintext: %q %v", limit, out, err)
		}
	}
}
