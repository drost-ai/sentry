package supportscan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const token = "sst_adm_Zm9vYmFyYmF6cXV1eHF1dXhmb29iYXJiYXpxdXV4cXV1eA"

func writeTarGz(t *testing.T, path string, files map[string]string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	os.WriteFile(path, buf.Bytes(), 0o644)
}

func TestScanFindsSeededAndPatternSecrets(t *testing.T) {
	dir := t.TempDir()
	secret := []byte("correct horse battery staple 123")
	os.WriteFile(filepath.Join(dir, "clean.json"), []byte(`{"status":"ok"}`), 0o644)
	os.WriteFile(filepath.Join(dir, "log.txt"), []byte("user logged in with "+base64.StdEncoding.EncodeToString(secret)), 0o644)
	writeTarGz(t, filepath.Join(dir, "bundle.tar.gz"), map[string]string{"a/config.json": "{}", "a/leak.txt": "token " + token})
	single := filepath.Join(t.TempDir(), "key.pem")
	os.WriteFile(single, []byte("-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE\n-----END EC PRIVATE KEY-----\n"), 0o600)
	findings, err := Scan([]string{dir, single}, []Seed{{Name: "secrets/platform/pg.pw", Value: secret}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range findings {
		name := filepath.Base(f.Path)
		if i := strings.Index(f.Path, "bundle.tar.gz!"); i >= 0 {
			name = f.Path[i:]
		}
		got[name+": "+f.What] = true
		if strings.Contains(f.What, string(secret)) || strings.Contains(f.What, token) {
			t.Fatal("a finding repeats the secret")
		}
	}
	for _, want := range []string{"log.txt: seeded secret secrets/platform/pg.pw (base64)", "bundle.tar.gz!a/leak.txt: pattern sentry-token", "key.pem: pattern pem-private-key"} {
		if !got[want] {
			t.Errorf("missing finding %q in %v", want, got)
		}
	}
	for k := range got {
		if strings.HasPrefix(k, "clean.json") || strings.Contains(k, "a/config.json") {
			t.Errorf("false positive %s", k)
		}
	}
}

func TestScanRefusesMissingRoots(t *testing.T) {
	if _, err := Scan([]string{filepath.Join(t.TempDir(), "absent")}, nil); err == nil {
		t.Fatal("missing root scanned as clean")
	}
	if _, err := Scan(nil, nil); err == nil {
		t.Fatal("no roots scanned as clean")
	}
}

func TestSeedsFromDir(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "clients"), 0o700)
	os.WriteFile(filepath.Join(dir, "clients", "admin.token"), []byte(token+"\n"), 0o600)
	seeds, err := SeedsFromDir(dir)
	if err != nil || len(seeds) != 1 || seeds[0].Name != filepath.Join("clients", "admin.token") {
		t.Fatalf("seeds %v %v", seeds, err)
	}
	f := filepath.Join(t.TempDir(), "x.txt")
	os.WriteFile(f, []byte("prefix "+token+" suffix"), 0o644)
	findings, _ := Scan([]string{f}, seeds)
	if len(findings) < 2 {
		t.Fatalf("token not found as both seed and pattern: %v", findings)
	}
}

func FuzzScanData(f *testing.F) {
	f.Add([]byte("-----BEGIN PRIVATE KEY-----"), []byte("secretvalue-1234567"))
	f.Fuzz(func(t *testing.T, data, seed []byte) {
		m := newMatcher([]Seed{{Name: "s", Value: seed}})
		for _, fd := range m.scan("x", data) {
			if fd.Path != "x" {
				t.Fatal("finding path changed")
			}
		}
	})
}
