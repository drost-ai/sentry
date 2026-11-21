package main

import (
	"archive/tar"
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/release"
)

func publicRootsFixture(t *testing.T) (string, publicRootsInventory, []release.File) {
	t.Helper()
	root, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "deploy", "dependencies", "inventory.json"))
	if err != nil {
		t.Fatal(err)
	}
	var inv inventory
	if err := json.Unmarshal(data, &inv); err != nil {
		t.Fatal(err)
	}
	files, err := loadPublicRoots(root, inv.PublicRoots)
	if err != nil {
		t.Fatal(err)
	}
	return root, inv.PublicRoots, files
}

func TestPublicRootsRequireReviewedInputs(t *testing.T) {
	_, inv, files := publicRootsFixture(t)
	temp := t.TempDir()
	dir := filepath.Join(temp, "deploy", "dependencies", "mozilla-ca-roots")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cacert.crt"), files[0].Data, 0o644); err != nil {
		t.Fatal(err)
	}
	license := filepath.Join(dir, "MPL-2.0.txt")
	if _, err := loadPublicRoots(temp, inv); err == nil || !strings.Contains(err.Error(), "MPL-2.0.txt") {
		t.Fatalf("missing MPL notice was not refused: %v", err)
	}
	if err := os.WriteFile(license, files[1].Data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPublicRoots(temp, inv); err != nil {
		t.Fatal(err)
	}
	for name, alter := range map[string]func(*publicRootsInventory){
		"changed bundle pin":  func(i *publicRootsInventory) { i.SHA256 = strings.Repeat("0", 64) },
		"changed license pin": func(i *publicRootsInventory) { i.LicenseSHA256 = strings.Repeat("0", 64) },
		"wrong root count":    func(i *publicRootsInventory) { i.Certificates++ },
		"unversioned source":  func(i *publicRootsInventory) { i.Source = "https://example.invalid/certdata.txt" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := inv
			alter(&bad)
			if _, err := loadPublicRoots(temp, bad); err == nil {
				t.Fatal("invalid root inventory was accepted")
			}
		})
	}
	// A replacement private/host trust bundle must not enter the built image.
	t.Setenv("SSL_CERT_FILE", filepath.Join(t.TempDir(), "unreviewed.pem"))
	got, err := loadPublicRoots(temp, inv)
	if err != nil || !reflect.DeepEqual(got, files) {
		t.Fatalf("release input changed with host trust configuration: %v", err)
	}
}

func TestPublicRootsVerifyAmazonCAUsingBuiltLayer(t *testing.T) {
	_, inv, files := publicRootsFixture(t)
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			var archive bytes.Buffer
			created := time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)
			img, err := release.WriteImageArchive(&archive, "test-roots:1", arch, created, files, nil)
			if err != nil {
				t.Fatal(err)
			}
			outer := tar.NewReader(&archive)
			want := "blobs/sha256/" + strings.TrimPrefix(img.DiffIDs[0], "sha256:")
			for {
				hdr, err := outer.Next()
				if err != nil {
					t.Fatalf("finding the image layer: %v", err)
				}
				if hdr.Name == want {
					break
				}
			}
			layer := tar.NewReader(outer)
			found := map[string][]byte{}
			for {
				hdr, err := layer.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				if hdr.Typeflag == tar.TypeDir {
					if hdr.Mode != 0o755 || hdr.Uid != 0 || hdr.Gid != 0 {
						t.Fatalf("invalid derived image directory: %+v", hdr)
					}
					continue
				}
				if hdr.Typeflag != tar.TypeReg || hdr.Mode != 0o644 || hdr.Uid != 0 || hdr.Gid != 0 || found[hdr.Name] != nil {
					t.Fatalf("invalid derived image asset: %+v", hdr)
				}
				found[hdr.Name], err = io.ReadAll(layer)
				if err != nil {
					t.Fatal(err)
				}
			}
			if sha(found[publicRootsPath]) != inv.SHA256 || sha(found[publicRootsLicense]) != inv.LicenseSHA256 ||
				!strings.Contains(string(found[publicRootsNotice]), inv.Source) {
				t.Fatal("the verified image layer lost a reviewed trust asset")
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(found[publicRootsPath]) {
				t.Fatal("Go cannot load the image CA bundle")
			}
			var target *x509.Certificate
			for rest := found[publicRootsPath]; ; {
				b, next := pem.Decode(rest)
				if b == nil {
					break
				}
				rest = next
				c, err := x509.ParseCertificate(b.Bytes)
				if err != nil {
					t.Fatal(err)
				}
				if c.Subject.CommonName == "Amazon Root CA 1" {
					target = c
					break
				}
			}
			if target == nil {
				t.Fatal("the expected CA in the public input is missing")
			}
			if _, err := target.Verify(x509.VerifyOptions{Roots: x509.NewCertPool(), CurrentTime: created}); err == nil {
				t.Fatal("negative control verified without its trusted root")
			}
			if _, err := target.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: created}); err != nil {
				t.Fatalf("Go rejected the bundled public root: %v", err)
			}
		})
	}
}
