package seal

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Copied into the predecessor's package by cross-version qualification.
// Only synthetic values and a disposable key are written to the selected dir.
func TestSealCompatibilityFixture(t *testing.T) {
	dir := os.Getenv("SENTRY_SEAL_COMPAT_DIR")
	if dir == "" {
		t.Skip("cross-version helper")
	}
	keyPath := filepath.Join(dir, "test.key")
	writing := os.Getenv("SENTRY_SEAL_COMPAT_MODE") == "write"
	if writing {
		if _, err := GenerateKeyFile(keyPath, "synthetic compatibility fixture"); err != nil {
			t.Fatal(err)
		}
	}
	key, err := LoadKeyFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1, 256, 4096, 65535, 65536, 65537, 131072} {
		plain := bytes.Repeat([]byte{0x57}, size)
		path := filepath.Join(dir, fmt.Sprintf("value-%d.ssb", size))
		if writing {
			data, err := SealBytes(key, "compatibility", plain)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
		} else {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			opened, err := OpenBytes(key, "compatibility", data, int64(size))
			if err != nil || !bytes.Equal(opened, plain) {
				t.Fatalf("size %d incompatible: %v", size, err)
			}
			data[len(data)-1] ^= 1
			if _, err := OpenBytes(key, "compatibility", data, int64(size)); err == nil {
				t.Fatalf("size %d corrupted content accepted", size)
			}
		}
	}
}
