package keys

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
)

// FuzzLocalUnwrapRejectsTampering: a wrapped key whose ciphertext or
// binding was changed never unwraps (no panic, no wrong key); only the
// exact wrapped form under its own binding yields the original key.
func FuzzLocalUnwrapRejectsTampering(f *testing.F) {
	dir := filepath.Join(f.TempDir(), "ring") // created owner-only
	if _, err := AddLocalKey(dir); err != nil {
		f.Fatal(err)
	}
	l, err := OpenLocal(dir)
	if err != nil {
		f.Fatal(err)
	}
	b := Binding{Installation: "inst", Target: "demo-web", Class: "routine", Unit: "sg_aaaaaaaaaaaaaaaaaaaaaaaaaa", Format: "dsa1"}
	dek, w, err := l.GenerateDataKey(context.Background(), b)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(w.Ciphertext, "")
	f.Add(w.Ciphertext[:10], "")
	f.Add(append([]byte{0}, w.Ciphertext...), "sg_other")
	f.Fuzz(func(t *testing.T, ct []byte, unit string) {
		tw, tb := w, b
		tw.Ciphertext = ct
		if unit != "" {
			tb.Unit = unit
		}
		got, err := l.Unwrap(context.Background(), tw, tb)
		exact := bytes.Equal(ct, w.Ciphertext) && tb == b
		switch {
		case exact && (err != nil || !bytes.Equal(got, dek)):
			t.Fatalf("the exact wrapped key did not unwrap: %v", err)
		case !exact && err == nil:
			t.Fatalf("a tampered wrapped key unwrapped (unit %q)", unit)
		}
	})
}
