package archive

import "testing"

func FuzzIndexedPendingKeyAndFlags(f *testing.F) {
	f.Add("18b0000000000000\x00ev1_00000000000000000000000000000000", []byte{1, 7})
	f.Add("18b0000000000000\x00", []byte{1, 1})
	f.Add("short", []byte{255})
	f.Add("", []byte{})
	f.Fuzz(func(t *testing.T, key string, flags []byte) { pendingTime(key); cursorTime(key); indexedFlags(flags) })
}
