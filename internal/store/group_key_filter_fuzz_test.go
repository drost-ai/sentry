package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func FuzzGroupKeyFilterHead(f *testing.F) {
	s := &Store{mac: []byte("fixed-fuzz-only-membership-key")}
	bitmap := make([]byte, 256)
	digest := sha256.Sum256(bitmap)
	head := groupKeyHead{Format: 3, Catalog: "test", History: "history", Group: "eg_test_d", Generation: 1, Revision: 1, Bytes: 256, Keys: 1, Digest: hex.EncodeToString(digest[:])}
	head.MAC = s.MAC([]byte("native-identity-key-filter/v3"), head.signing())
	raw, _ := json.Marshal(head)
	f.Add(raw)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"format":1,"bytes":-1}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 8192 {
			return
		}
		cache := &keyFilterRuntime{}
		first, ok := cache.head(raw, s)
		second, again := cache.head(raw, s)
		if ok != again || ok && first != second {
			t.Fatal("immutable head authentication changed on cache hit")
		}
		if ok {
			if first.Bytes < 256 || first.Bytes > keyFilterMaxBytes || first.Bytes&(first.Bytes-1) != 0 || !first.authentic(s) {
				t.Fatal("invalid bounded certificate authenticated")
			}
			bits := make([]byte, first.Bytes)
			_ = keyFilterContains(bits, keyFilterPositions(raw))
		}
	})
}
