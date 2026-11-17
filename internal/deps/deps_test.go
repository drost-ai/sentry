package deps

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func TestBuiltinManifestPinsEveryPlatform(t *testing.T) {
	m, err := Decode(Builtin())
	if err != nil {
		t.Fatal(err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		c, p, err := m.Find("postgresql", arch)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(c.PullReference(p), "docker.io/library/postgres@sha256:") || strings.Contains(c.PullReference(p), ":17") {
			t.Fatalf("pull reference %s must be the digest, never the tag", c.PullReference(p))
		}
		if !strings.HasPrefix(c.LocalReference(p), "drost-sentry-dep-postgresql:17.11-bookworm-"+arch+"-") {
			t.Fatalf("local reference %s", c.LocalReference(p))
		}
	}
	if _, _, err := m.Find("postgresql", "riscv64"); err == nil || !strings.Contains(err.Error(), "no other image is substituted") {
		t.Fatalf("unpinned platform: %v", err)
	}
	if _, _, err := m.Find("redis", "amd64"); err == nil {
		t.Fatal("an unknown component was found")
	}
}

func TestDecodeRefusesIncompletePins(t *testing.T) {
	base := func() map[string]any {
		var m map[string]any
		json.Unmarshal(Builtin(), &m)
		return m
	}
	comp := func(m map[string]any) map[string]any { return m["components"].([]any)[0].(map[string]any) }
	cases := map[string]func(map[string]any){
		"unknown field": func(m map[string]any) { m["latest"] = true },
		"tag only":      func(m map[string]any) { comp(m)["index_digest"] = "" },
		"platform by tag": func(m map[string]any) {
			comp(m)["platforms"].([]any)[0].(map[string]any)["manifest_digest"] = "17.11-bookworm"
		},
		"no config digest":   func(m map[string]any) { delete(comp(m)["platforms"].([]any)[0].(map[string]any), "config_digest") },
		"no redistribution":  func(m map[string]any) { comp(m)["delivery"].(map[string]any)["drost_redistribution"] = "" },
		"no licenses":        func(m map[string]any) { comp(m)["licenses"] = []string{} },
		"repeated platform":  func(m map[string]any) { p := comp(m)["platforms"].([]any); comp(m)["platforms"] = append(p, p[0]) },
		"wrong format":       func(m map[string]any) { m["format"] = "drost.sentry.dependency-manifest.v0" },
		"origin with scheme": func(m map[string]any) { comp(m)["origin"] = "https://docker.io/library/postgres" },
	}
	for name, mutate := range cases {
		m := base()
		mutate(m)
		data, _ := json.Marshal(m)
		if _, err := Decode(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// image builds a docker save archive of one image with the given layers.
type image struct {
	arch   string
	layers [][]byte
	oci    bool
	gzip   bool
	extra  int // additional images in manifest.json
}

func (im image) build(t testing.TB) ([]byte, Platform) {
	t.Helper()
	var diffIDs []string
	for _, l := range im.layers {
		diffIDs = append(diffIDs, sum(l))
	}
	config, _ := json.Marshal(map[string]any{"os": "linux", "architecture": im.arch, "rootfs": map[string]any{"type": "layers", "diff_ids": diffIDs}})
	cfgDigest := sum(config)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	put := func(name string, data []byte) {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg})
		tw.Write(data)
	}
	cfgName := strings.TrimPrefix(cfgDigest, "sha256:") + ".json"
	if im.oci {
		cfgName = "blobs/sha256/" + strings.TrimPrefix(cfgDigest, "sha256:")
	}
	put(cfgName, config)
	var layerNames []string
	for i, l := range im.layers {
		stored := l
		if im.gzip {
			var z bytes.Buffer
			zw := gzip.NewWriter(&z)
			zw.Write(l)
			zw.Close()
			stored = z.Bytes()
		}
		name := fmt.Sprintf("layer%d/layer.tar", i)
		if im.oci {
			name = "blobs/sha256/" + strings.TrimPrefix(sum(stored), "sha256:")
		}
		put(name, stored)
		layerNames = append(layerNames, name)
	}
	entries := []map[string]any{{"Config": cfgName, "RepoTags": []string{"drost-sentry-dep-postgresql:test"}, "Layers": layerNames}}
	for i := 0; i < im.extra; i++ {
		entries = append(entries, entries[0])
	}
	idx, _ := json.Marshal(entries)
	put("manifest.json", idx)
	tw.Close()
	return buf.Bytes(), Platform{OS: "linux", Arch: im.arch, ManifestDigest: sum([]byte("m")), ConfigDigest: cfgDigest}
}

func writeTemp(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "image.tar")
	os.WriteFile(path, data, 0o644)
	return path
}

func TestVerifyArchive(t *testing.T) {
	layers := [][]byte{[]byte("layer one contents"), bytes.Repeat([]byte("two"), 5000)}
	for _, im := range []image{{arch: "arm64", layers: layers}, {arch: "amd64", layers: layers, oci: true}, {arch: "arm64", layers: layers, oci: true, gzip: true}} {
		data, p := im.build(t)
		facts, err := VerifyArchive(writeTemp(t, data), p)
		if err != nil {
			t.Fatalf("%+v: %v", im, err)
		}
		if facts.Layers != 2 || facts.ConfigDigest != p.ConfigDigest {
			t.Fatalf("facts %+v", facts)
		}
	}
	data, p := image{arch: "arm64", layers: layers}.build(t)
	refuse := func(name string, data []byte, p Platform, want string) {
		t.Helper()
		if _, err := VerifyArchive(writeTemp(t, data), p); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	other := p
	other.ConfigDigest = sum([]byte("another image"))
	refuse("another configuration", data, other, "is not the pinned")
	amd := p
	amd.Arch = "amd64"
	refuse("another architecture", data, amd, "pinned linux/amd64")
	tampered := bytes.Replace(data, []byte("layer one contents"), []byte("layer 1 contents!!"), 1)
	refuse("tampered layer", tampered, p, "hashes to")
	two, p2 := image{arch: "arm64", layers: layers, extra: 1}.build(t)
	refuse("two images", two, p2, "exactly one image")
	refuse("not an archive", []byte("plain text"), p, "")
}

// fakeEngine stands in for the docker CLI.
type fakeEngine struct {
	images  map[string]string // reference -> image ID
	archive map[string][]byte // configuration digest -> docker save bytes
	calls   []string
	pullErr error
	// containerd models Docker's containerd image store: a pulled image's
	// ID is the manifest digest it was pulled by, and a configuration
	// digest is not a reference the engine resolves.
	containerd bool
	// pulledID, when set, is the ID a pull produces (a wrong image).
	pulledID string
}

func (f *fakeEngine) run(_ context.Context, _ io.Writer, args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	switch args[0] {
	case "image":
		if id, ok := f.images[args[len(args)-1]]; ok {
			return []byte(id + "\n"), nil
		}
		return nil, errors.New("no such image")
	case "pull":
		if f.pullErr != nil {
			return nil, f.pullErr
		}
		ref := args[len(args)-1]
		switch {
		case f.pulledID != "":
			f.images[ref] = f.pulledID
		case f.containerd:
			f.images[ref] = ref[strings.Index(ref, "@")+1:]
		default:
			for cfg := range f.archive {
				f.images[ref], f.images[cfg] = cfg, cfg
			}
		}
		return nil, nil
	case "tag":
		f.images[args[2]] = f.images[args[1]]
		return nil, nil
	case "save":
		cfg := f.images[args[3]]
		return nil, os.WriteFile(args[2], f.archive[cfg], 0o644)
	case "load":
		data, _ := os.ReadFile(args[2])
		for cfg, a := range f.archive {
			if bytes.Equal(a, data) {
				f.images[cfg] = cfg
			}
		}
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected docker %v", args)
}

func fakeSetup(t *testing.T) (*fakeEngine, *Manifest, Component, Platform) {
	data, p := image{arch: "arm64", layers: [][]byte{[]byte("base"), []byte("postgres")}}.build(t)
	f := &fakeEngine{images: map[string]string{}, archive: map[string][]byte{p.ConfigDigest: data}}
	old := Docker
	Docker = f.run
	t.Cleanup(func() { Docker = old })
	m, _ := Decode(Builtin())
	c := m.Components[0]
	c.Platforms = []Platform{p}
	m.Components[0] = c
	return f, m, c, p
}

// Docker's containerd image store gives a pulled image the ID of the
// manifest it was pulled by; the pinned image is accepted under that ID,
// tagged through its pull reference, and found present afterwards. A
// pulled image that is neither the pinned configuration nor the pinned
// manifest is refused (found on Docker 29.1.3, contract 2026-11-16.1).
func TestEnsureOnTheContainerdImageStore(t *testing.T) {
	ctx := context.Background()
	f, _, c, p := fakeSetup(t)
	f.containerd = true
	got, err := Ensure(ctx, c, p, ModeUpstream, "", nil)
	if err != nil || !strings.Contains(got, "pulled") {
		t.Fatalf("containerd store pull: %q %v", got, err)
	}
	if id := ImageID(ctx, c.LocalReference(p)); id != p.ManifestDigest {
		t.Fatalf("local reference is %s, not the pinned manifest %s", id, p.ManifestDigest)
	}
	tagged := false
	for _, call := range f.calls {
		tagged = tagged || call == "tag "+c.PullReference(p)+" "+c.LocalReference(p)
	}
	if !tagged {
		t.Fatalf("not tagged through the pull reference: %v", f.calls)
	}
	f.calls = nil
	if got, err := Ensure(ctx, c, p, ModeUpstream, "", nil); err != nil || !strings.Contains(got, "present") || len(f.calls) != 1 {
		t.Fatalf("present: %q %v %v", got, err, f.calls)
	}
	// Held only under the pull reference: tagged, not pulled again.
	delete(f.images, c.LocalReference(p))
	f.calls = nil
	if got, err := Ensure(ctx, c, p, ModeUpstream, "", nil); err != nil || !strings.Contains(got, "tagged") {
		t.Fatalf("held by digest: %q %v %v", got, err, f.calls)
	}
	for _, call := range f.calls {
		if strings.HasPrefix(call, "pull") {
			t.Fatalf("pulled again: %v", f.calls)
		}
	}
	if !Held(ctx, c, p) {
		t.Fatal("the pinned image held on the containerd store is reported missing")
	}
	// A pull that yields another image is refused and never tagged.
	f.images = map[string]string{}
	f.pulledID = sum([]byte("another image"))
	f.calls = nil
	if _, err := Ensure(ctx, c, p, ModeUpstream, "", nil); err == nil || !strings.Contains(err.Error(), "refusing it") {
		t.Fatalf("wrong pulled image accepted: %v", err)
	}
	for _, call := range f.calls {
		if strings.HasPrefix(call, "tag") {
			t.Fatalf("a refused image was tagged: %v", f.calls)
		}
	}
}

func TestEnsureFetchVerifyAndLoad(t *testing.T) {
	ctx := context.Background()
	f, m, c, p := fakeSetup(t)

	// Offline without a cache: stop with what to do; nothing pulled.
	if _, err := Ensure(ctx, c, p, ModeOffline, "", nil); err == nil || !strings.Contains(err.Error(), "drostctl deps fetch") {
		t.Fatalf("offline without cache: %v", err)
	}
	// An unavailable pin stops; no tag is tried.
	f.pullErr = errors.New("manifest unknown")
	if _, err := Ensure(ctx, c, p, ModeUpstream, "", nil); err == nil || !strings.Contains(err.Error(), "no other tag or version is substituted") {
		t.Fatalf("unavailable pin: %v", err)
	}
	for _, call := range f.calls {
		if strings.HasPrefix(call, "pull") && (!strings.Contains(call, "@sha256:") || !strings.Contains(call, "--platform linux/arm64")) {
			t.Fatalf("pulled by something other than the platform digest: %s", call)
		}
	}
	f.pullErr = nil

	// Fetch into a cache, then verify it offline.
	dir := t.TempDir()
	idx, err := Fetch(ctx, m, []string{"postgresql"}, []string{"arm64"}, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Entries) != 1 || idx.Entries[0].ConfigDigest != p.ConfigDigest || idx.Entries[0].PulledFrom != c.PullReference(p) {
		t.Fatalf("index %+v", idx)
	}
	if checks, err := VerifyCache(m, dir); err != nil || !checks[0].Verified {
		t.Fatalf("verify %+v %v", checks, err)
	}

	// A fresh engine loads it offline.
	f.images = map[string]string{}
	f.calls = nil
	got, err := Ensure(ctx, c, p, ModeOffline, dir, nil)
	if err != nil || !strings.Contains(got, "loaded from the cache") {
		t.Fatalf("offline load: %q %v", got, err)
	}
	for _, call := range f.calls {
		if strings.HasPrefix(call, "pull") {
			t.Fatalf("offline acquisition contacted a registry: %s", call)
		}
	}
	// Present now: nothing more is done.
	f.calls = nil
	if got, err := Ensure(ctx, c, p, ModeUpstream, "", nil); err != nil || !strings.Contains(got, "present") || len(f.calls) != 1 {
		t.Fatalf("present: %q %v %v", got, err, f.calls)
	}

	// A tampered cache is refused before anything is loaded.
	file := filepath.Join(dir, idx.Entries[0].File)
	data, _ := os.ReadFile(file)
	os.WriteFile(file, bytes.Replace(data, []byte("postgres"), []byte("postgrex"), 1), 0o644)
	if checks, err := VerifyCache(m, dir); err == nil || checks[0].Verified {
		t.Fatal("a tampered cache verified")
	}
	f.images = map[string]string{}
	f.calls = nil
	if _, err := Ensure(ctx, c, p, ModeOffline, dir, nil); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("tampered cache loaded: %v", err)
	}
	for _, call := range f.calls {
		if strings.HasPrefix(call, "load") {
			t.Fatal("a tampered archive reached docker load")
		}
	}
	// Even with the index rewritten to match, the archive itself fails.
	tampered, _ := os.ReadFile(file)
	idx.Entries[0].SHA256 = strings.TrimPrefix(sum(tampered), "sha256:")
	raw, _ := json.Marshal(idx)
	os.WriteFile(filepath.Join(dir, CacheIndexFile), raw, 0o644)
	if _, err := VerifyCache(m, dir); err == nil || !strings.Contains(err.Error(), "failed verification") {
		t.Fatalf("rewritten index: %v", err)
	}
}

func TestCacheIndexIsStrict(t *testing.T) {
	for name, doc := range map[string]string{
		"unknown field":   `{"format":"drost.sentry.dependency-cache.v1","created_at":"2026-10-28T00:00:00Z","entries":[],"trusted":true}`,
		"path escape":     `{"format":"drost.sentry.dependency-cache.v1","created_at":"2026-10-28T00:00:00Z","entries":[{"component":"postgresql","arch":"arm64","file":"../x.tar"}]}`,
		"hidden file":     `{"format":"drost.sentry.dependency-cache.v1","created_at":"2026-10-28T00:00:00Z","entries":[{"component":"postgresql","arch":"arm64","file":".x.tar"}]}`,
		"wrong format":    `{"format":"drost.sentry.dependency-cache.v2","created_at":"2026-10-28T00:00:00Z","entries":[]}`,
		"unknown arch":    `{"format":"drost.sentry.dependency-cache.v1","created_at":"2026-10-28T00:00:00Z","entries":[{"component":"postgresql","arch":"s390x","file":"x.tar"}]}`,
		"trailing object": `{"format":"drost.sentry.dependency-cache.v1","created_at":"2026-10-28T00:00:00Z","entries":[]}{}`,
	} {
		if _, err := DecodeCacheIndex([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
