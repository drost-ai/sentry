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
		"docs/qualification/e04-runs/cp11/README.md": "",
		"internal/frontdoor/frontdoor.go":            "",
	} {
		got := pathFindings("tree", path)
		if want == "" && len(got) > 0 || want != "" && (len(got) == 0 || got[0].Kind != want) {
			t.Errorf("%s: %v, want %q", path, got, want)
		}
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
