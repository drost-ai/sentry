package deps

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
)

// maxSmallFile bounds the archive members kept in memory (the index and
// image configurations); layers are only hashed.
const maxSmallFile = 4 << 20

// ArchiveFacts is what VerifyArchive established about an image archive.
type ArchiveFacts struct {
	ConfigDigest string   `json:"config_digest"`
	RepoTags     []string `json:"repo_tags"`
	Layers       int      `json:"layers"`
}

type member struct {
	sha      string // of the stored bytes
	plainSHA string // of the decompressed bytes when stored gzip-compressed
	data     []byte
}

// VerifyArchive checks an image archive written by docker save (the
// classic layout or the OCI layout) against a pinned platform image
// without any engine: exactly one image, whose configuration has the
// pinned digest, the platform's OS and architecture, and whose every
// layer hashes to the configuration's diff ID in order. Nothing in the
// archive is trusted before these checks.
func VerifyArchive(file string, p Platform) (*ArchiveFacts, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	members, err := readMembers(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	idx, ok := members["manifest.json"]
	if !ok || idx.data == nil {
		return nil, fmt.Errorf("%s: no manifest.json: not a docker save archive", file)
	}
	var entries []struct {
		Config   string
		RepoTags []string
		Layers   []string
	}
	if err := json.Unmarshal(idx.data, &entries); err != nil || len(entries) != 1 {
		return nil, fmt.Errorf("%s: manifest.json must describe exactly one image", file)
	}
	e := entries[0]
	cfg, ok := members[path.Clean(e.Config)]
	if !ok || cfg.data == nil {
		return nil, fmt.Errorf("%s: image configuration %q is missing", file, e.Config)
	}
	if "sha256:"+cfg.sha != p.ConfigDigest {
		return nil, fmt.Errorf("%s: image configuration sha256:%s is not the pinned %s", file, cfg.sha, p.ConfigDigest)
	}
	var config struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		RootFS       struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := json.Unmarshal(cfg.data, &config); err != nil {
		return nil, fmt.Errorf("%s: image configuration: %w", file, err)
	}
	if config.OS != p.OS || config.Architecture != p.Arch {
		return nil, fmt.Errorf("%s: image is %s/%s, pinned %s/%s", file, config.OS, config.Architecture, p.OS, p.Arch)
	}
	if len(e.Layers) != len(config.RootFS.DiffIDs) || len(e.Layers) == 0 {
		return nil, fmt.Errorf("%s: %d layers for %d diff IDs", file, len(e.Layers), len(config.RootFS.DiffIDs))
	}
	for i, l := range e.Layers {
		m, ok := members[path.Clean(l)]
		if !ok {
			return nil, fmt.Errorf("%s: layer %d (%s) is missing", file, i, l)
		}
		got := "sha256:" + m.sha
		if m.plainSHA != "" {
			got = "sha256:" + m.plainSHA
		}
		if got != config.RootFS.DiffIDs[i] {
			return nil, fmt.Errorf("%s: layer %d hashes to %s, the configuration names %s", file, i, got, config.RootFS.DiffIDs[i])
		}
	}
	return &ArchiveFacts{ConfigDigest: p.ConfigDigest, RepoTags: e.RepoTags, Layers: len(e.Layers)}, nil
}

// readMembers hashes every regular file of a tar stream and keeps the
// small ones.
func readMembers(r io.Reader) (map[string]member, error) {
	out := map[string]member{}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("reading the archive: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(h.Name)
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("archive member %s appears twice", name)
		}
		m, err := hashMember(tr, h.Size)
		if err != nil {
			return nil, fmt.Errorf("archive member %s: %w", name, err)
		}
		out[name] = m
	}
}

func hashMember(r io.Reader, size int64) (member, error) {
	raw := sha256.New()
	var small bytes.Buffer
	var w io.Writer = raw
	if size <= maxSmallFile {
		w = io.MultiWriter(raw, &small)
	}
	br := bufio.NewReader(io.TeeReader(r, w))
	var m member
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		// A compressed layer: its diff ID is the digest of the plain tar.
		zr, err := gzip.NewReader(br)
		if err != nil {
			return m, err
		}
		plain := sha256.New()
		if _, err := io.Copy(plain, zr); err != nil {
			return m, err
		}
		m.plainSHA = hex.EncodeToString(plain.Sum(nil))
	}
	if _, err := io.Copy(io.Discard, br); err != nil {
		return m, err
	}
	m.sha = hex.EncodeToString(raw.Sum(nil))
	if size <= maxSmallFile {
		m.data = small.Bytes()
	}
	return m, nil
}

type hasher struct{ h hash.Hash }

func newHash() *hasher                        { return &hasher{sha256.New()} }
func (h *hasher) Write(p []byte) (int, error) { return h.h.Write(p) }
func (h *hasher) hex() string                 { return hex.EncodeToString(h.h.Sum(nil)) }
