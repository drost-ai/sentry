// Package release defines Sentry's installable artifacts (E04 CP-02): the
// release manifest that names every CLI archive and OCI image by digest,
// architecture and compatibility; the publisher signature over it; the
// customer's independently configured trust policy; and verification that
// runs before anything from a release is executed or loaded.
//
// A digest proves an artifact only relative to a trusted reference. The
// reference here is the manifest, and the manifest is trusted only when its
// Ed25519 signature verifies under a publisher key the customer configured
// in the trust policy, for an artifact class the policy allows. A checksum
// file fetched from the same place as the artifact is never enough.
package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Formats.
const (
	ManifestFormat    = "drost.sentry.release-manifest.v1"
	TrustPolicyFormat = "drost.sentry.trust-policy.v1"
	ManifestFile      = "release-manifest.json"
	SignatureFile     = "release-manifest.json.sig"
)

// Publisher classes. Only "official" releases come from Drost's hosted,
// authorized signing; this repository never mints that identity. Local test
// keys and customer builds are evaluation artifacts and must be allowed by
// name in a trust policy.
const (
	ClassOfficial      = "official"
	ClassLocalTest     = "local-test"
	ClassCustomerBuilt = "customer-built"
)

// Artifact kinds.
const (
	KindCLIArchive = "cli-archive"
	KindOCIImage   = "oci-image"
)

// Manifest is a release's signed description.
type Manifest struct {
	Format        string        `json:"format"`
	Product       string        `json:"product"`
	Version       string        `json:"version"`
	Channel       string        `json:"channel"`
	Source        Source        `json:"source"`
	Build         Build         `json:"build"`
	Compatibility Compatibility `json:"compatibility"`
	Artifacts     []Artifact    `json:"artifacts"`
	// Documents are other files of the release (dependency manifest,
	// SBOM, notices) bound by digest.
	Documents []Document `json:"documents"`
	Publisher Publisher  `json:"publisher"`
}

// Source names the exact code the release was built from.
type Source struct {
	Repository string    `json:"repository"`
	Commit     string    `json:"commit"`
	CommitTime time.Time `json:"commit_time"`
	TreeClean  bool      `json:"tree_clean"`
}

// Build records how the binaries were produced.
type Build struct {
	GoVersion string   `json:"go_version"`
	Flags     []string `json:"flags"`
	Builder   Builder  `json:"builder"`
	// Reproducible is true when the build fixes every input that varies
	// between hosts (toolchain, trimmed paths, no build ID, fixed archive
	// metadata), so a rebuild at the same commit yields the same digests.
	Reproducible bool `json:"reproducible"`
}

// Builder identifies where the build ran. Kind "local" is a developer or
// customer host; "hosted-ci" is an authorized hosted workflow run, whose
// identity is proven by its own attestation, not by this field.
type Builder struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// Compatibility states which persisted and public formats this release
// reads and writes, and which releases it upgrades from.
type Compatibility struct {
	APIVersion           string   `json:"api_version"`
	ProfileFormats       []string `json:"profile_formats"`
	PlanFormats          []string `json:"plan_formats"`
	BboltSchema          int      `json:"bbolt_catalog_schema"`
	PostgresSchema       int      `json:"postgresql_catalog_schema"`
	FrontDoorStateFormat string   `json:"frontdoor_audit_format"`
	// PlatformConfigFeatures are the optional platform configuration
	// fields this release's platform reads (for example "frontdoors").
	// drostctl renders a field only for a release that lists it, so a
	// rollback to an older platform never meets a field it would refuse.
	PlatformConfigFeatures []string `json:"platform_config_features,omitempty"`
	UpgradeFrom            []string `json:"upgrade_from"`
	MinDockerEngine        string   `json:"min_docker_engine"`
	MinCompose             string   `json:"min_compose"`
}

// Artifact is one installable file.
type Artifact struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	// Contents are the executables inside, by digest.
	Contents []Content `json:"contents"`
	Image    *Image    `json:"image,omitempty"`
}

// Content is one file inside an artifact.
type Content struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Image identifies an OCI image inside an image archive.
type Image struct {
	Reference      string   `json:"reference"`
	ConfigDigest   string   `json:"config_digest"`
	ManifestDigest string   `json:"manifest_digest"`
	DiffIDs        []string `json:"diff_ids"`
}

// Identifies reports whether a Docker engine's image ID is this image's:
// the classic image store uses the configuration digest as the image ID,
// Docker's containerd image store the manifest digest (preview contract
// 2026-11-16.1).
func (img Image) Identifies(engineID string) bool {
	return engineID != "" && (engineID == img.ConfigDigest || engineID == img.ManifestDigest)
}

// Document is a non-executable release file bound by digest.
type Document struct {
	Name   string `json:"name"`
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// Publisher names who signed the manifest and in which class.
type Publisher struct {
	ID    string `json:"id"`
	Class string `json:"class"`
	KeyID string `json:"key_id"`
}

var (
	hexDigest   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	ociDigest   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	commitHex   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	versionRe   = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	fileNameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	artifactRe  = regexp.MustCompile(`^[a-z][a-z0-9-]{1,63}$`)
	contentPath = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$`)
)

// Validate checks a manifest's own structure.
func (m *Manifest) Validate() error {
	var errs []string
	fail := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if m.Format != ManifestFormat {
		fail("format must be %s", ManifestFormat)
	}
	if m.Product != "drost-sentry" || !versionRe.MatchString(m.Version) {
		fail("product/version %q %q", m.Product, m.Version)
	}
	if !commitHex.MatchString(m.Source.Commit) {
		fail("source.commit must be a full commit ID")
	}
	switch m.Publisher.Class {
	case ClassOfficial, ClassLocalTest, ClassCustomerBuilt:
	default:
		fail("publisher.class %q", m.Publisher.Class)
	}
	if m.Publisher.Class == ClassOfficial && m.Build.Builder.Kind != "hosted-ci" {
		fail("an official release must come from hosted CI")
	}
	seen := map[string]bool{}
	for _, a := range m.Artifacts {
		key := a.Name + "/" + a.OS + "/" + a.Arch
		if !artifactRe.MatchString(a.Name) || seen[key] || !fileNameRe.MatchString(a.File) || seen["file:"+a.File] {
			fail("artifact %q (%s) name or file is invalid or repeated", a.Name, a.File)
		}
		seen[key], seen["file:"+a.File] = true, true
		if a.OS != "linux" || (a.Arch != "amd64" && a.Arch != "arm64") {
			fail("artifact %s is for %s/%s; releases are linux/amd64 and linux/arm64", a.Name, a.OS, a.Arch)
		}
		if !hexDigest.MatchString(a.SHA256) || a.Size <= 0 {
			fail("artifact %s digest/size", a.Name)
		}
		for _, c := range a.Contents {
			if !contentPath.MatchString(c.Path) || strings.Contains(c.Path, "..") || !hexDigest.MatchString(c.SHA256) {
				fail("artifact %s content %q", a.Name, c.Path)
			}
		}
		switch a.Kind {
		case KindCLIArchive:
			if a.Image != nil {
				fail("artifact %s: a CLI archive has no image", a.Name)
			}
		case KindOCIImage:
			if a.Image == nil || !ociDigest.MatchString(a.Image.ConfigDigest) || !ociDigest.MatchString(a.Image.ManifestDigest) || len(a.Image.DiffIDs) == 0 || a.Image.Reference == "" {
				fail("artifact %s: image identity incomplete", a.Name)
			} else {
				for _, d := range a.Image.DiffIDs {
					if !ociDigest.MatchString(d) {
						fail("artifact %s diff id %q", a.Name, d)
					}
				}
			}
		default:
			fail("artifact %s kind %q", a.Name, a.Kind)
		}
	}
	if len(m.Artifacts) == 0 {
		fail("no artifacts")
	}
	for _, d := range m.Documents {
		if !fileNameRe.MatchString(d.File) || !hexDigest.MatchString(d.SHA256) || seen["file:"+d.File] {
			fail("document %q", d.File)
		}
		seen["file:"+d.File] = true
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		return fmt.Errorf("release manifest invalid: %s", strings.Join(errs, "; "))
	}
	return nil
}

// Find returns the artifact with name for arch.
func (m *Manifest) Find(name, arch string) (Artifact, bool) {
	for _, a := range m.Artifacts {
		if a.Name == name && a.Arch == arch {
			return a, true
		}
	}
	return Artifact{}, false
}

// Document returns the named document.
func (m *Manifest) Document(name string) (Document, bool) {
	for _, d := range m.Documents {
		if d.Name == name {
			return d, true
		}
	}
	return Document{}, false
}

// Encode renders the manifest exactly as it is signed.
func (m *Manifest) Encode() []byte {
	data, _ := json.MarshalIndent(m, "", "  ")
	return append(data, '\n')
}

// DecodeManifest strictly decodes manifest bytes.
func DecodeManifest(data []byte) (*Manifest, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("release manifest: %w", err)
	}
	if dec.More() {
		return nil, errors.New("release manifest: trailing data")
	}
	return &m, m.Validate()
}

// TrustPolicy is the customer's own statement of which publishers and
// artifact classes it accepts. It is obtained independently of any release
// download (for an official release, from Drost's published key; for an
// evaluation, from the person who built the bundle).
type TrustPolicy struct {
	Format     string             `json:"format"`
	Publishers []TrustedPublisher `json:"publishers"`
	// RequireCleanTree refuses releases built from a modified checkout.
	RequireCleanTree bool `json:"require_clean_tree"`
	// AllowedCommits, when set, are the only source commits accepted.
	AllowedCommits []string `json:"allowed_commits,omitempty"`
	// RequireProvenance refuses a release without a build provenance
	// document consistent with its manifest.
	RequireProvenance bool `json:"require_provenance,omitempty"`
}

// TrustedPublisher is one accepted signing key and the classes it may sign.
type TrustedPublisher struct {
	ID        string   `json:"id"`
	KeyID     string   `json:"key_id"`
	PublicKey string   `json:"public_key"`
	Classes   []string `json:"classes"`
	// Builders, when set, are the only builders whose releases this
	// publisher's signature is accepted for: builder URIs ("kind:id")
	// matched exactly or, ending in "*", by prefix.
	Builders []string `json:"builders,omitempty"`
	Note     string   `json:"note,omitempty"`
}

// DecodeTrustPolicy strictly decodes a trust policy.
func DecodeTrustPolicy(data []byte) (*TrustPolicy, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p TrustPolicy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("trust policy: %w", err)
	}
	if p.Format != TrustPolicyFormat || len(p.Publishers) == 0 {
		return nil, fmt.Errorf("trust policy must be %s with at least one publisher", TrustPolicyFormat)
	}
	for _, pub := range p.Publishers {
		raw, err := base64.StdEncoding.DecodeString(pub.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize || KeyID(raw) != pub.KeyID {
			return nil, fmt.Errorf("trust policy publisher %q key is malformed or its key_id does not match", pub.ID)
		}
		if len(pub.Classes) == 0 {
			return nil, fmt.Errorf("trust policy publisher %q allows no class", pub.ID)
		}
		for _, c := range pub.Classes {
			if c != ClassOfficial && c != ClassLocalTest && c != ClassCustomerBuilt {
				return nil, fmt.Errorf("trust policy publisher %q class %q", pub.ID, c)
			}
		}
	}
	return &p, nil
}

// KeyID derives a publisher key identifier.
func KeyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return "rk_" + hex.EncodeToString(sum[:8])
}

// Verified is a manifest that passed signature and policy checks.
type Verified struct {
	Manifest  *Manifest
	Publisher TrustedPublisher
	Digest    string // SHA-256 of the signed manifest bytes
}

// VerifyManifest checks the signature over the exact manifest bytes under
// the trust policy and returns the decoded manifest. Nothing else about the
// release is trusted before this passes.
func VerifyManifest(manifestBytes, signature []byte, policy *TrustPolicy) (*Verified, error) {
	if len(signature) != ed25519.SignatureSize {
		return nil, errors.New("release signature is malformed")
	}
	var head struct {
		Publisher Publisher `json:"publisher"`
	}
	if err := json.Unmarshal(manifestBytes, &head); err != nil {
		return nil, fmt.Errorf("release manifest: %w", err)
	}
	var pub *TrustedPublisher
	for i := range policy.Publishers {
		if policy.Publishers[i].KeyID == head.Publisher.KeyID {
			pub = &policy.Publishers[i]
		}
	}
	if pub == nil {
		return nil, fmt.Errorf("release is signed by key %q, which the trust policy does not trust", head.Publisher.KeyID)
	}
	raw, _ := base64.StdEncoding.DecodeString(pub.PublicKey)
	if !ed25519.Verify(raw, manifestBytes, signature) {
		return nil, errors.New("release signature does not verify under the trusted publisher key")
	}
	m, err := DecodeManifest(manifestBytes)
	if err != nil {
		return nil, err
	}
	allowed := false
	for _, c := range pub.Classes {
		allowed = allowed || c == m.Publisher.Class
	}
	if !allowed {
		return nil, fmt.Errorf("release class %q is not allowed for publisher %q by the trust policy", m.Publisher.Class, pub.ID)
	}
	if m.Publisher.ID != pub.ID {
		return nil, fmt.Errorf("release names publisher %q but is signed by %q's key", m.Publisher.ID, pub.ID)
	}
	if policy.RequireCleanTree && !m.Source.TreeClean {
		return nil, errors.New("release was built from a modified source tree, which the trust policy refuses")
	}
	if len(policy.AllowedCommits) > 0 {
		ok := false
		for _, c := range policy.AllowedCommits {
			ok = ok || c == m.Source.Commit
		}
		if !ok {
			return nil, fmt.Errorf("release source commit %s is not allowed by the trust policy", m.Source.Commit)
		}
	}
	if !builderAllowed(pub.Builders, m.Build.Builder) {
		return nil, fmt.Errorf("release was built by %q, which the trust policy does not trust for publisher %q", BuilderURI(m.Build.Builder), pub.ID)
	}
	sum := sha256.Sum256(manifestBytes)
	return &Verified{Manifest: m, Publisher: *pub, Digest: hex.EncodeToString(sum[:])}, nil
}

// SHA256Hex digests bytes.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// FileSHA256 digests a file.
func FileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// CheckFile verifies one release file against its expected digest and size
// (size < 0 skips the size check).
func CheckFile(dir, file, wantSHA string, wantSize int64) error {
	if !fileNameRe.MatchString(file) {
		return fmt.Errorf("release file name %q is invalid", file)
	}
	got, n, err := FileSHA256(filepath.Join(dir, file))
	if err != nil {
		return err
	}
	if got != wantSHA || (wantSize >= 0 && n != wantSize) {
		return fmt.Errorf("%s does not match the signed manifest (sha256 %s, size %d)", file, got, n)
	}
	return nil
}

// Report is the result of verifying a release directory.
type Report struct {
	Version        string `json:"version"`
	ManifestSHA256 string `json:"manifest_sha256"`
	Publisher      string `json:"publisher"`
	Class          string `json:"class"`
	Official       bool   `json:"official"`
	ClassNote      string `json:"class_note"`
	SourceCommit   string `json:"source_commit"`
	Arch           string `json:"arch"`
	Builder        string `json:"builder"`
	Provenance     string `json:"provenance"`
	// Attestation says what kind of signature this verification rests on;
	// drostctl verifies the publisher's signature, not hosted attestations.
	Attestation string   `json:"attestation"`
	Verified    []string `json:"verified_files"`
	Missing     []string `json:"missing_for_arch,omitempty"`
}

// VerifyDir verifies the manifest in dir and every file it names for arch
// (all architectures when arch is ""), plus every document.
func VerifyDir(dir, arch string, policy *TrustPolicy) (*Verified, *Report, error) {
	mb, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		return nil, nil, err
	}
	sig, err := os.ReadFile(filepath.Join(dir, SignatureFile))
	if err != nil {
		return nil, nil, err
	}
	v, err := VerifyManifest(mb, sig, policy)
	if err != nil {
		return nil, nil, err
	}
	m := v.Manifest
	rep := &Report{Version: m.Version, ManifestSHA256: v.Digest, Publisher: m.Publisher.ID, Class: m.Publisher.Class, Official: m.Publisher.Class == ClassOfficial,
		SourceCommit: m.Source.Commit, Arch: arch, ClassNote: ClassNote(m.Publisher.Class)}
	for _, name := range []string{"cli", "runtime", "edge"} {
		if arch != "" {
			if _, ok := m.Find(name, arch); !ok {
				rep.Missing = append(rep.Missing, name)
			}
		}
	}
	if len(rep.Missing) > 0 {
		return nil, rep, fmt.Errorf("release %s has no %s artifact(s) for linux/%s", m.Version, strings.Join(rep.Missing, ", "), arch)
	}
	for _, a := range m.Artifacts {
		if arch != "" && a.Arch != arch {
			continue
		}
		if err := CheckFile(dir, a.File, a.SHA256, a.Size); err != nil {
			return nil, rep, err
		}
		rep.Verified = append(rep.Verified, a.File)
	}
	for _, d := range m.Documents {
		if err := CheckFile(dir, d.File, d.SHA256, -1); err != nil {
			return nil, rep, err
		}
		rep.Verified = append(rep.Verified, d.File)
	}
	rep.Builder = BuilderURI(m.Build.Builder)
	if rep.Provenance, err = CheckProvenance(dir, m, policy); err != nil {
		return nil, rep, err
	}
	rep.Attestation = AttestationNote(m.Publisher.Class)
	return v, rep, nil
}

// AttestationNote states what a verified release's signature proves.
func AttestationNote(class string) string {
	if class == ClassOfficial {
		return "publisher signature by the official release key verified; the hosted build attestation is verified separately (gh attestation verify, docs/release-artifacts.md#hosted-attestations) and is a release gate until the hosted workflow has run"
	}
	return "local signature only: no hosted attestation exists for this " + class + " release"
}

// ClassNote explains what a publisher class proves.
func ClassNote(class string) string {
	switch class {
	case ClassOfficial:
		return "official Drost release signed by the hosted release identity"
	case ClassLocalTest:
		return "evaluation artifact signed with a local test key; not an official Drost release or hosted attestation"
	case ClassCustomerBuilt:
		return "built and signed by the customer from source; not an official Drost release"
	}
	return "unknown class"
}
