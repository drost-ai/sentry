package deps

import (
	"os"
	"path/filepath"
	"testing"
)

func FuzzDecodeManifest(f *testing.F) {
	f.Add(Builtin())
	f.Add([]byte(`{"format":"drost.sentry.dependency-manifest.v1","components":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := Decode(data)
		if err == nil {
			for _, c := range m.Components {
				for _, p := range c.Platforms {
					if _, _, err := m.Find(c.Name, p.Arch); err != nil {
						t.Fatalf("validated manifest cannot find %s/%s", c.Name, p.Arch)
					}
				}
			}
		}
	})
}

func FuzzDecodeCacheIndex(f *testing.F) {
	f.Add([]byte(`{"format":"drost.sentry.dependency-cache.v1","created_at":"2026-10-28T00:00:00Z","entries":[{"component":"postgresql","arch":"arm64","file":"a.tar"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		idx, err := DecodeCacheIndex(data)
		if err == nil {
			for _, e := range idx.Entries {
				if filepath.Base(e.File) != e.File {
					t.Fatalf("accepted a path %q", e.File)
				}
			}
		}
	})
}

func FuzzVerifyArchive(f *testing.F) {
	seed, p := image{arch: "arm64", layers: [][]byte{[]byte("a"), []byte("b")}}.build(f)
	f.Add(seed)
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "a.tar")
		os.WriteFile(path, data, 0o644)
		VerifyArchive(path, p)
	})
}
