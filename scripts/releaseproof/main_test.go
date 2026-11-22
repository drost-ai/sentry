package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/drost-ai/sentry/internal/release"
)

const fixtureCommit = "5107fb26a4403b8c66c34351ae1c65cbcda64e97"
const hosted = "hosted-ci:https://github.com/drost-ai/sentry/.github/workflows/release.yml@refs/heads/main#123/1"

func manifestFixture() *release.Manifest {
	m := &release.Manifest{
		Version: "0.5.0-rc.11", Source: release.Source{Commit: fixtureCommit, TreeClean: true},
		Compatibility: release.Compatibility{UpgradeFrom: []string{"0.5.0-rc.10", "0.5.0-rc.8"}},
		Publisher:     release.Publisher{Class: release.ClassLocalTest, ID: "local-evaluation"},
		Build: release.Build{GoVersion: "go1.27.4", Flags: []string{"-trimpath"},
			Builder: release.Builder{Kind: "local", ID: "local:linux/amd64"}, Reproducible: true},
		Documents: []release.Document{
			{Name: "sbom", File: "sbom.spdx.json", SHA256: "same SBOM"},
			{Name: release.ProvenanceDocument, File: release.ProvenanceFile, SHA256: "local provenance"},
		},
	}
	for _, a := range []string{"amd64", "arm64"} {
		for _, binary := range []string{"cli", "runtime", "edge", "sensor"} {
			m.Artifacts = append(m.Artifacts, release.Artifact{Name: binary, Arch: a, OS: "linux", File: binary + "-" + a + ".tar", SHA256: "same payload"})
		}
	}
	return m
}

func TestReproducedPayloadMatchesOfficialClassButNotDifferentInputs(t *testing.T) {
	a, b := manifestFixture(), manifestFixture()
	b.Publisher = release.Publisher{Class: release.ClassOfficial, ID: "drost"}
	b.Build.Builder = release.Builder{Kind: "hosted-ci", ID: hosted}
	b.Documents[1].SHA256 = "official provenance"
	slices.Reverse(b.Artifacts)
	slices.Reverse(b.Documents)
	if payloadFingerprint(a) != payloadFingerprint(b) {
		t.Fatal("matching installable bytes depend on signing class, provenance or directory order")
	}
	if err := checkIdentity(b, identity{a.Version, "0.5.0-rc.10,0.5.0-rc.8", fixtureCommit, release.ClassOfficial, hosted}); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*release.Manifest){
		"requested version": func(m *release.Manifest) { m.Version = "0.0.0-qualify" },
		"predecessors":      func(m *release.Manifest) { m.Compatibility.UpgradeFrom = nil },
		"installable hash":  func(m *release.Manifest) { m.Artifacts[0].SHA256 = "changed payload" },
		"source commit":     func(m *release.Manifest) { m.Source.Commit = "another commit" },
		"build flags":       func(m *release.Manifest) { m.Build.Flags = nil },
		"SBOM":              func(m *release.Manifest) { m.Documents[0].SHA256 = "changed SBOM" },
	} {
		t.Run(name, func(t *testing.T) {
			current := manifestFixture()
			mutate(current)
			if payloadFingerprint(current) == payloadFingerprint(a) {
				t.Fatal("changed proof scope accepted")
			}
		})
	}
	incorrect := identity{a.Version, "0.5.0-rc.10,0.5.0-rc.8", fixtureCommit, release.ClassOfficial, hosted + "0"}
	if err := checkIdentity(b, incorrect); err == nil {
		t.Fatal("wrong hosted run accepted")
	}
}

func TestCompleteTransferAndMatchingPublisher(t *testing.T) {
	dir := t.TempDir()
	m := manifestFixture()
	files := []string{release.ManifestFile, release.SignatureFile, "publisher-key.pem"}
	for _, a := range m.Artifacts {
		files = append(files, a.File)
	}
	for _, d := range m.Documents {
		files = append(files, d.File)
	}
	for _, name := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := bundlePins(dir, entries, m)
	if err != nil || len(pins) != len(files) {
		t.Fatalf("matching bundle: %d, %v", len(pins), err)
	}
	if err := os.WriteFile(filepath.Join(dir, release.SignatureFile), []byte("changed transfer"), 0o644); err != nil {
		t.Fatal(err)
	}
	after, err := bundlePins(dir, entries, m)
	if err != nil || slices.Equal(pins, after) {
		t.Fatal("changed signature absent from full bundle comparison")
	}
	if err := os.WriteFile(filepath.Join(dir, "unexpected.txt"), []byte("ignore me"), 0o644); err != nil {
		t.Fatal(err)
	}
	entries, err = os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bundlePins(dir, entries, m); err == nil {
		t.Fatal("unverified extra file accepted")
	}

	raw := ed25519.PublicKey(bytes.Repeat([]byte{1}, ed25519.PublicKeySize))
	der, err := x509.MarshalPKIXPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	trusted := release.TrustedPublisher{PublicKey: base64.StdEncoding.EncodeToString(raw)}
	if err := checkPublisherPEM(public, trusted); err != nil {
		t.Fatal(err)
	}
	trusted.PublicKey = base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	if err := checkPublisherPEM(public, trusted); err == nil {
		t.Fatal("in-band public key superseded independent trust")
	}
}

func TestOfficialProofRequiresBothExpectedDigestsWhereSupplied(t *testing.T) {
	e := evidence{PayloadSHA256: "reproduced", BundleSHA256: "protected output"}
	for _, tc := range []struct{ payload, bundle string }{
		{"", "protected output"},
		{"wrong payload", ""},
		{"reproduced", "wrong transfer"},
	} {
		if compare(e, release.ClassOfficial, tc.payload, tc.bundle) == nil {
			t.Fatalf("invalid handoff accepted: %v", tc)
		}
	}
	if err := compare(e, release.ClassOfficial, "reproduced", "protected output"); err != nil {
		t.Fatal(err)
	}
}
