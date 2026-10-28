package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

// File is one file placed into an archive or image layer.
type File struct {
	Path string
	Mode int64
	Data []byte
}

// writeTar writes files (and their parent directories) in sorted order
// with fixed ownership and modification time, so the bytes depend only on
// the contents.
func writeTar(w io.Writer, files []File, mtime time.Time) error {
	tw := tar.NewWriter(w)
	sorted := append([]File(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	dirs := map[string]bool{}
	var walk func(p string) error
	walk = func(p string) error {
		d := path.Dir(p)
		if d == "." || d == "/" || dirs[d] {
			return nil
		}
		if err := walk(d); err != nil {
			return err
		}
		dirs[d] = true
		return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: d + "/", Mode: 0o755, ModTime: mtime})
	}
	for _, f := range sorted {
		if strings.HasPrefix(f.Path, "/") || strings.Contains(f.Path, "..") {
			return fmt.Errorf("archive path %q must be relative", f.Path)
		}
		if err := walk(f.Path); err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: f.Path, Mode: f.Mode, Size: int64(len(f.Data)), ModTime: mtime}); err != nil {
			return err
		}
		if _, err := tw.Write(f.Data); err != nil {
			return err
		}
	}
	return tw.Close()
}

// WriteTarGz writes a deterministic gzip-compressed tar archive.
func WriteTarGz(w io.Writer, files []File, mtime time.Time) error {
	gz, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	// No name, no modification time: the header depends on nothing else.
	if err := writeTar(gz, files, mtime); err != nil {
		return err
	}
	return gz.Close()
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type ociDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type imageConfig struct {
	Architecture string            `json:"architecture"`
	OS           string            `json:"os"`
	Created      time.Time         `json:"created"`
	Config       imageRunConfig    `json:"config"`
	RootFS       imageRootFS       `json:"rootfs"`
	History      []imageHistory    `json:"history"`
	Labels       map[string]string `json:"-"`
}

type imageRunConfig struct {
	Env        []string          `json:"Env"`
	WorkingDir string            `json:"WorkingDir"`
	Labels     map[string]string `json:"Labels"`
}

type imageRootFS struct {
	Type    string   `json:"type"`
	DiffIDs []string `json:"diff_ids"`
}

type imageHistory struct {
	Created   time.Time `json:"created"`
	CreatedBy string    `json:"created_by"`
}

// WriteImageArchive writes a single-layer image built from files as an
// archive that both `docker load` formats accept: an OCI image layout
// (index.json, oci-layout, blobs/sha256) plus the Docker archive
// manifest.json pointing at the same blobs. The layer is an uncompressed
// tar, so its digest is also its diff ID. ref is the tag to load as.
func WriteImageArchive(w io.Writer, ref, arch string, created time.Time, files []File, labels map[string]string) (*Image, error) {
	if !strings.Contains(ref, ":") {
		return nil, errors.New("image reference needs a tag")
	}
	var layer bytes.Buffer
	if err := writeTar(&layer, files, created); err != nil {
		return nil, err
	}
	layerDigest := digestOf(layer.Bytes())
	cfg := imageConfig{Architecture: arch, OS: "linux", Created: created.UTC(),
		Config:  imageRunConfig{Env: []string{"PATH=/sentry"}, WorkingDir: "/", Labels: labels},
		RootFS:  imageRootFS{Type: "layers", DiffIDs: []string{layerDigest}},
		History: []imageHistory{{Created: created.UTC(), CreatedBy: "drost-sentry release builder (single scratch layer)"}}}
	cfgBytes, _ := json.Marshal(cfg)
	cfgDigest := digestOf(cfgBytes)
	manifest := map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        ociDescriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: cfgDigest, Size: int64(len(cfgBytes))},
		"layers":        []ociDescriptor{{MediaType: "application/vnd.oci.image.layer.v1.tar", Digest: layerDigest, Size: int64(layer.Len())}},
	}
	manBytes, _ := json.Marshal(manifest)
	manDigest := digestOf(manBytes)
	name, tag, _ := strings.Cut(ref, ":")
	index := map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.index.v1+json",
		"manifests": []ociDescriptor{{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: manDigest, Size: int64(len(manBytes)),
			Annotations: map[string]string{"io.containerd.image.name": "docker.io/library/" + name + ":" + tag, "org.opencontainers.image.ref.name": tag}}},
	}
	indexBytes, _ := json.Marshal(index)
	blob := func(d string) string { return "blobs/sha256/" + strings.TrimPrefix(d, "sha256:") }
	dockerManifest, _ := json.Marshal([]map[string]any{{"Config": blob(cfgDigest), "RepoTags": []string{ref}, "Layers": []string{blob(layerDigest)}}})
	outer := []File{
		{Path: blob(layerDigest), Mode: 0o644, Data: layer.Bytes()},
		{Path: blob(cfgDigest), Mode: 0o644, Data: cfgBytes},
		{Path: blob(manDigest), Mode: 0o644, Data: manBytes},
		{Path: "index.json", Mode: 0o644, Data: indexBytes},
		{Path: "manifest.json", Mode: 0o644, Data: dockerManifest},
		{Path: "oci-layout", Mode: 0o644, Data: []byte(`{"imageLayoutVersion":"1.0.0"}`)},
	}
	if err := writeTar(w, outer, created); err != nil {
		return nil, err
	}
	return &Image{Reference: ref, ConfigDigest: cfgDigest, ManifestDigest: manDigest, DiffIDs: []string{layerDigest}}, nil
}

// Signer signs release manifests.
type Signer struct {
	ID    string
	KeyID string
	key   ed25519.PrivateKey
}

type signingKeyFile struct {
	Format string `json:"format"`
	Role   string `json:"role"`
	KeyID  string `json:"key_id"`
	Seed   string `json:"seed"`
}

// RolePublisher is the role of a release signing key file.
const RolePublisher = "release-publisher"

// GenerateSigningKey creates a publisher key file (owner-only, never
// overwriting).
func GenerateSigningKey(path string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	data, _ := json.MarshalIndent(signingKeyFile{Format: "drost.sentry.signing-key.v1", Role: RolePublisher, KeyID: KeyID(pub), Seed: base64.StdEncoding.EncodeToString(priv.Seed())}, "", "  ")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// LoadSigner reads a publisher key file.
func LoadSigner(path, publisherID string) (*Signer, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must not be accessible by group or other users", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f signingKeyFile
	if err := json.Unmarshal(data, &f); err != nil || f.Role != RolePublisher {
		return nil, fmt.Errorf("%s is not a release publisher key", path)
	}
	seed, err := base64.StdEncoding.DecodeString(f.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s holds a malformed key", path)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return &Signer{ID: publisherID, KeyID: KeyID(priv.Public().(ed25519.PublicKey)), key: priv}, nil
}

// Sign returns the detached signature of manifest bytes.
func (s *Signer) Sign(manifest []byte) []byte { return ed25519.Sign(s.key, manifest) }

// TrustedPublisher returns the trust policy entry for this signer.
func (s *Signer) TrustedPublisher(classes []string, note string) TrustedPublisher {
	return TrustedPublisher{ID: s.ID, KeyID: s.KeyID, PublicKey: base64.StdEncoding.EncodeToString(s.key.Public().(ed25519.PublicKey)), Classes: classes, Note: note}
}

// PublicKeyPEM returns the public key as PEM, for verifying the manifest
// signature with OpenSSL before any Sentry binary has been verified.
func (s *Signer) PublicKeyPEM() []byte {
	der, _ := x509.MarshalPKIXPublicKey(s.key.Public())
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}
