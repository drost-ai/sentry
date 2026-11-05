package store

import (
	"bytes"
	"testing"
)

func FuzzLifecycleReference(f *testing.F) {
	b, _ := EncodeLifecycleReference(LifecycleReference{CohortID: "lc1_0000000000000000000000000000000000000000000000000000000000000001", Slot: 0, Part: LifecycleRecord})
	f.Add(b)
	f.Add([]byte("legacy"))
	f.Add([]byte{3})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 256 {
			return
		}
		ref, yes, err := ParseLifecycleReference(b)
		if !yes || err != nil {
			return
		}
		encoded, err := EncodeLifecycleReference(ref)
		if err != nil || !bytes.Equal(encoded, b) {
			t.Fatal("reference does not roundtrip")
		}
	})
}
