package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func tarOf(t *testing.T, files map[string][]byte, compress bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	var tw *tar.Writer
	var zw *gzip.Writer
	if compress {
		zw = gzip.NewWriter(&buf)
		tw = tar.NewWriter(zw)
	} else {
		tw = tar.NewWriter(&buf)
	}
	for name, data := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg})
		tw.Write(data)
	}
	tw.Close()
	if zw != nil {
		zw.Close()
	}
	return buf.Bytes()
}

func gzipOf(t *testing.T, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A release can contain gzip profiles and logs alongside gzip OCI layers.
// Accepting those files must not hide secrets in their expanded contents.
func TestCompressedNonArchiveMembersAreScanned(t *testing.T) {
	token := "sst_adm_" + strings.Repeat("A", 43)
	archive := tarOf(t, map[string][]byte{
		"docs/cpu.pprof":  gzipOf(t, []byte{0x0a, 0x03, 0x08, 0x01}),
		"docs/run.txt.gz": gzipOf(t, []byte("authorization="+token)),
	}, true)
	found, n, err := scanArchive("cli.tar.gz", archive, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("scanned %d members, want 2", n)
	}
	for _, f := range found {
		if f.Kind == "Sentry bearer token" && strings.Contains(f.Path, "run.txt.gz!gzip") {
			return
		}
	}
	t.Fatalf("compressed secret not found: %+v", found)
}

func TestCompressedMemberCorruptionAndMalformedArchiveFailClosed(t *testing.T) {
	corrupt := gzipOf(t, []byte("log content"))
	corrupt[len(corrupt)-8] ^= 1 // gzip checksum, after a valid compressed payload
	for name, body := range map[string][]byte{
		"log.txt.gz":   corrupt,
		"layer.tar.gz": gzipOf(t, []byte("this is not a tar archive")),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := scanArchive("runtime.oci.tar", tarOf(t, map[string][]byte{name: body}, false), 0)
			if err == nil {
				t.Fatal("corrupt compressed member or named archive was accepted")
			}
		})
	}
	outer := tarOf(t, map[string][]byte{"docs/ok.txt": []byte("ok")}, true)
	outer[len(outer)-8] ^= 1
	if _, _, err := scanArchive("cli.tar.gz", outer, 0); err == nil {
		t.Fatal("outer archive with a corrupt gzip checksum was accepted")
	}
}

// Positive controls: each excluded kind is found, also inside an image
// layer nested in an image archive.
func TestExcludedContentIsFound(t *testing.T) {
	// Built from parts so this file is not itself key material.
	pem := []byte("-----BEGIN EC " + "PRIVATE KEY-----\n" + strings.Repeat("MHcCAQEEIBkg4LVWM9nuwNSk", 3) + "\n-----END EC " + "PRIVATE KEY-----\n")
	layer := tarOf(t, map[string][]byte{
		"product-planning/notes.md": []byte("plan"),
		"etc/key.pem":               pem,
		"state/admin.token":         []byte("sst_adm_" + strings.Repeat("A", 43)),
	}, true)
	image := tarOf(t, map[string][]byte{"blobs/sha256/abc": layer, "index.json": []byte("{}")}, false)
	found, n, err := scanArchive("runtime.oci.tar", image, 0)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, f := range found {
		kinds[f.Kind] = true
	}
	for _, want := range []string{"planning material", "private key PEM", "Sentry bearer token", "credential or key file"} {
		if !kinds[want] {
			t.Errorf("nested layer: %s not found (found %v)", want, found)
		}
	}
	if n < 4 {
		t.Fatalf("scanned %d members", n)
	}
	for path, want := range map[string]string{
		".claude/settings.json":                      "agent workspace",
		"defender-agent/main.go":                     "private agent or challenge code",
		"deploy/compose/.state/secrets/platform.key": "raw installation state",
		"x/gitea-install/state.checkpoints.json":     "raw installation state",
		"catalog/catalog.db":                         "catalog or spool file",
		"agents/triage/agent.json":                   "",
		"docs/qualification/e04-runs/cp11/README.md": "internal qualification log",
		"tests/e05/q01run.py":                        "internal qualification log",
		"internal/frontdoor/frontdoor.go":            "",
	} {
		got := pathFindings("tree", path)
		if want == "" && len(got) > 0 || want != "" && (len(got) == 0 || got[0].Kind != want) {
			t.Errorf("%s: %v, want %q", path, got, want)
		}
	}
	if len(contentFindings("tree", "x", []byte("/"+"Users/devuser/work"))) == 0 {
		t.Error("a developer local path was not found")
	}
	if len(contentFindings("tree", "x", []byte("178."+"105.12.34"))) == 0 {
		t.Error("an internal VPS IP was not found")
	}
	if len(contentFindings("tree", "x", []byte("target="+"private"+"kind"))) == 0 {
		t.Error("an internal target name was not found")
	}
	if len(contentFindings("tree", "x", []byte(`{"format": "drost.sentry.local-key.v1", "id": "k", "key": "`+strings.Repeat("c2VjcmV0", 4)+`"}`))) == 0 {
		t.Error("a local key file was not found")
	}
	if len(contentFindings("tree", "x", []byte("import \"github.com/drost-platform/"+"security-gateway/internal/defender\""))) == 0 {
		t.Error("a predecessor import was not found")
	}
	if len(contentFindings("tree", "x", []byte(`pem.Block{Type: "EC PRIVATE KEY"}`))) != 0 {
		t.Error("code naming a PEM type was reported as key material")
	}
	if !isExecutable([]byte{0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1}) || !isExecutable([]byte("\x7fELF\x02\x01")) || isExecutable([]byte("# Markdown")) {
		t.Error("executable detection")
	}
	if !aiModules.MatchString("github.com/anthropics/anthropic-sdk-go") || aiModules.MatchString("github.com/modelcontextprotocol/go-sdk") {
		t.Error("AI module rule")
	}
}
