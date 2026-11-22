// releaseproof binds reproducible installable payloads across publisher
// classes and checks one complete, publisher-verified release directory.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/drost-ai/sentry/internal/release"
)

type identity struct {
	version, upgradeFrom, commit, class, builder string
}

type filePin struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

type evidence struct {
	PayloadSHA256  string    `json:"payload_sha256"`
	BundleSHA256   string    `json:"bundle_sha256"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	SourceCommit   string    `json:"source_commit"`
	Version        string    `json:"version"`
	Class          string    `json:"class"`
	Builder        string    `json:"builder"`
	Files          []filePin `json:"files"`
}

var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

func requestedUpgrades(s string) []string {
	var out []string
	for raw := range strings.SplitSeq(s, ",") {
		if value := strings.TrimSpace(raw); value != "" {
			out = append(out, value)
		}
	}
	return out
}

func checkIdentity(m *release.Manifest, want identity) error {
	if !commitPattern.MatchString(want.commit) || m.Source.Commit != want.commit || !m.Source.TreeClean ||
		m.Version != want.version || !slices.Equal(m.Compatibility.UpgradeFrom, requestedUpgrades(want.upgradeFrom)) ||
		m.Publisher.Class != want.class || !m.Build.Reproducible {
		return errors.New("release differs from the requested version, upgrade list, class or clean source commit")
	}
	switch want.class {
	case release.ClassLocalTest:
		if m.Build.Builder.Kind != "local" || want.builder != "" {
			return errors.New("qualification requires a local-test build")
		}
	case release.ClassOfficial:
		if m.Publisher.ID != "drost" || m.Build.Builder.Kind != "hosted-ci" ||
			want.builder == "" || release.BuilderURI(m.Build.Builder) != want.builder {
			return errors.New("release differs from the current protected hosted builder")
		}
	default:
		return errors.New("unsupported proof class")
	}
	return nil
}

func payloadFingerprint(m *release.Manifest) string {
	artifacts := slices.Clone(m.Artifacts)
	slices.SortFunc(artifacts, func(a, b release.Artifact) int { return strings.Compare(a.File, b.File) })
	var documents []release.Document
	for _, doc := range m.Documents {
		// This signed provenance names the actual publisher and builder.
		// VerifyDir checks it separately in each release, not across classes.
		if doc.Name != release.ProvenanceDocument {
			documents = append(documents, doc)
		}
	}
	slices.SortFunc(documents, func(a, b release.Document) int { return strings.Compare(a.File, b.File) })
	b, _ := json.Marshal(struct {
		Version       string
		Source        release.Source
		GoVersion     string
		Flags         []string
		Compatibility release.Compatibility
		Artifacts     []release.Artifact
		Documents     []release.Document
	}{m.Version, m.Source, m.Build.GoVersion, m.Build.Flags, m.Compatibility, artifacts, documents})
	return release.SHA256Hex(b)
}

func checkPublisherPEM(data []byte, publisher release.TrustedPublisher) error {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("the bundled publisher public key is malformed")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	public, ok := key.(ed25519.PublicKey)
	trusted, decodeErr := base64.StdEncoding.DecodeString(publisher.PublicKey)
	if err != nil || decodeErr != nil || !ok || !bytes.Equal(public, trusted) {
		return errors.New("the bundled publisher public key differs from the trusted publisher")
	}
	return nil
}

func bundlePins(dir string, entries []os.DirEntry, m *release.Manifest) ([]filePin, error) {
	expected := map[string]bool{release.ManifestFile: true, release.SignatureFile: true, "publisher-key.pem": true}
	subjects := map[string]bool{}
	for _, a := range m.Artifacts {
		subject := a.Name + "/" + a.Arch
		if a.OS != "linux" || (a.Arch != "amd64" && a.Arch != "arm64") ||
			!slices.Contains([]string{"cli", "runtime", "edge", "sensor"}, a.Name) || subjects[subject] || expected[a.File] {
			return nil, errors.New("unexpected or duplicate installable release subject")
		}
		subjects[subject], expected[a.File] = true, true
	}
	for _, d := range m.Documents {
		if expected[d.File] {
			return nil, errors.New("duplicate release file")
		}
		expected[d.File] = true
	}
	if len(subjects) != 8 || len(entries) != len(expected) {
		return nil, errors.New("release member inventory is incomplete or contains unverified files")
	}
	var pins []filePin
	for _, entry := range entries {
		if !expected[entry.Name()] {
			return nil, fmt.Errorf("unexpected release file %q", entry.Name())
		}
		digest, _, err := release.FileSHA256(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		pins = append(pins, filePin{entry.Name(), digest})
	}
	return pins, nil
}

func inspect(dir string, policy *release.TrustPolicy, want identity) (evidence, error) {
	if !policy.RequireCleanTree || !policy.RequireProvenance {
		return evidence{}, errors.New("release proof needs an independently supplied clean-tree and provenance policy")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return evidence{}, err
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return evidence{}, err
		}
		if !info.Mode().IsRegular() {
			return evidence{}, fmt.Errorf("release file %q is not regular", entry.Name())
		}
	}
	verified, _, err := release.VerifyDir(dir, "", policy)
	if err != nil {
		return evidence{}, err
	}
	m := verified.Manifest
	if err := checkIdentity(m, want); err != nil {
		return evidence{}, err
	}
	public, err := os.ReadFile(filepath.Join(dir, "publisher-key.pem"))
	if err != nil {
		return evidence{}, err
	}
	if err := checkPublisherPEM(public, verified.Publisher); err != nil {
		return evidence{}, err
	}
	pins, err := bundlePins(dir, entries, m)
	if err != nil {
		return evidence{}, err
	}
	all, _ := json.Marshal(pins)
	return evidence{payloadFingerprint(m), release.SHA256Hex(all), verified.Digest, m.Source.Commit,
		m.Version, m.Publisher.Class, release.BuilderURI(m.Build.Builder), pins}, nil
}

func compare(got evidence, class, payload, bundle string) error {
	if class == release.ClassOfficial && got.PayloadSHA256 != payload {
		return errors.New("official payload differs from the reproduced named local-test payload")
	}
	if bundle != "" && got.BundleSHA256 != bundle {
		return errors.New("transferred bundle differs from the verified protected build")
	}
	return nil
}

func run() error {
	var want identity
	var dir, policyPath, payload, bundle string
	flag.StringVar(&dir, "dir", "", "release directory")
	flag.StringVar(&policyPath, "policy", "", "independent strict publisher trust policy")
	flag.StringVar(&want.version, "version", "", "expected release version")
	flag.StringVar(&want.upgradeFrom, "upgrade-from", "", "expected declared predecessors")
	flag.StringVar(&want.commit, "commit", "", "expected full source commit")
	flag.StringVar(&want.class, "class", "", "local-test or official")
	flag.StringVar(&want.builder, "builder", "", "expected exact hosted builder for an official result")
	flag.StringVar(&payload, "expect-payload", "", "required reproduced payload digest for an official result")
	flag.StringVar(&bundle, "expect-bundle", "", "expected protected build bundle digest after transfer")
	flag.Parse()
	data, err := os.ReadFile(policyPath)
	if err != nil {
		return err
	}
	policy, err := release.DecodeTrustPolicy(data)
	if err != nil {
		return err
	}
	got, err := inspect(dir, policy, want)
	if err != nil {
		return err
	}
	if err := compare(got, want.class, payload, bundle); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(got)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "releaseproof:", err)
		os.Exit(1)
	}
}
