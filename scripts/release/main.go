// Command release builds an installable Sentry release bundle from a
// source checkout (E04 CP-02): static linux/amd64 and linux/arm64
// binaries, a CLI archive and three OCI image archives per architecture (runtime, edge, sensor), the
// third-party notices of every linked module, an SPDX SBOM, and a release
// manifest signed with the given publisher key.
//
//	go run ./scripts/release -version 0.4.0-preview.1 -out dist/0.4.0-preview.1 \
//	    -key ~/.drost-sentry/release-test.key -publisher local-evaluation -class local-test \
//	    -policy-out dist/trust-policy.local-test.json
//
// The output is an evaluation bundle. A local-test or customer-built class
// is never an official Drost release; this program cannot produce one. The
// trust policy is written outside the bundle: whoever installs the bundle
// must obtain it through a separate channel.
package main

import (
	"bytes"
	"debug/buildinfo"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/deps"
	"github.com/drost-ai/sentry/internal/emergency"
	"github.com/drost-ai/sentry/internal/localctl"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/release"
	"github.com/drost-ai/sentry/internal/store"
)

const toolchain = "go1.27.4"

// Binaries by artifact.
var (
	cliBinaries     = []string{"drostctl", "sentry-mcp", "sentry-match"}
	runtimeBinaries = []string{"sentry-platform", "sentry-gateway"}
	edgeBinaries    = []string{"sentry-frontdoor", "sentry-restoration"}
	// sensorBinaries are the Kubernetes sensor image's (E05): the node and
	// audit agents (drostctl sensor deploys it by digest).
	sensorBinaries = []string{"sentry-sensor"}
)

type reviewedModule struct {
	Path              string            `json:"path"`
	Version           string            `json:"version"`
	License           string            `json:"license"`
	LicenseConcluded  string            `json:"license_concluded"`
	AdditionalNotices []release.Content `json:"additional_notices"`
	SourceNotices     []sourceNotice    `json:"source_notices"`
}

type inventory struct {
	Format      string               `json:"format"`
	PublicRoots publicRootsInventory `json:"public_ca_roots"`
	Toolchain   struct {
		Version          string         `json:"version"`
		License          string         `json:"license"`
		LicenseConcluded string         `json:"license_concluded"`
		PatentsSHA256    string         `json:"patents_sha256"`
		SourceNotices    []sourceNotice `json:"source_notices"`
	} `json:"toolchain"`
	Modules []reviewedModule `json:"modules"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func run() error {
	version := flag.String("version", "", "release version (semver)")
	out := flag.String("out", "", "output directory (must not exist)")
	keyFile := flag.String("key", "", "publisher signing key (created with -new-key)")
	newKey := flag.Bool("new-key", false, "create -key if it does not exist")
	publisher := flag.String("publisher", "local-evaluation", "publisher identifier")
	class := flag.String("class", release.ClassLocalTest, "local-test or customer-built")
	policyOut := flag.String("policy-out", "", "write a trust policy for this key here (outside the bundle)")
	archs := flag.String("arch", "amd64,arm64", "architectures")
	upgradeFrom := flag.String("upgrade-from", "", "comma-separated release versions this one upgrades from")
	flag.Parse()
	if *version == "" || *out == "" || *keyFile == "" {
		return errors.New("-version, -out and -key are required")
	}
	builder := release.Builder{Kind: "local", ID: builderID()}
	switch *class {
	case release.ClassLocalTest, release.ClassCustomerBuilt:
	case release.ClassOfficial:
		// Only the authorized hosted workflow builds official releases;
		// the official signing key exists only in its protected
		// environment, which is what makes the class true.
		ref := os.Getenv("GITHUB_WORKFLOW_REF")
		repo := os.Getenv("GITHUB_REPOSITORY")
		if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("GITHUB_EVENT_NAME") != "workflow_dispatch" ||
			os.Getenv("GITHUB_REF") != "refs/heads/main" || repo == "" || ref != repo+"/.github/workflows/release.yml@refs/heads/main" {
			return errors.New("-class official is built only by the hosted release workflow (.github/workflows/release.yml)")
		}
		builder = release.Builder{Kind: "hosted-ci", ID: "https://github.com/" + ref + "#" + os.Getenv("GITHUB_RUN_ID") + "/" + os.Getenv("GITHUB_RUN_ATTEMPT")}
	default:
		return errors.New("-class must be local-test or customer-built (official releases come only from the hosted release workflow)")
	}
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s exists; a release directory is written once", *out)
	}
	if *newKey {
		if _, err := os.Stat(*keyFile); errors.Is(err, fs.ErrNotExist) {
			if err := release.GenerateSigningKey(*keyFile); err != nil {
				return err
			}
		}
	}
	signer, err := release.LoadSigner(*keyFile, *publisher)
	if err != nil {
		return err
	}
	root, err := repoRoot()
	if err != nil {
		return err
	}
	commit, err := git(root, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	status, err := git(root, "status", "--porcelain", "--untracked-files=no")
	if err != nil {
		return err
	}
	ct, err := git(root, "show", "-s", "--format=%ct", "HEAD")
	if err != nil {
		return err
	}
	secs, _ := strconv.ParseInt(ct, 10, 64)
	commitTime := time.Unix(secs, 0).UTC()
	var inv inventory
	inventoryBytes, err := os.ReadFile(filepath.Join(root, "deploy", "dependencies", "inventory.json"))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(inventoryBytes, &inv); err != nil {
		return err
	}
	imageTrustFiles, err := loadPublicRoots(root, inv.PublicRoots)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "drost-release-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	ldflags := "-s -w -buildid= -X github.com/drost-ai/sentry/internal/version.Version=" + *version
	flags := []string{"-trimpath", "-buildvcs=true", "-ldflags=" + ldflags}
	channel := "evaluation"
	if *class == release.ClassOfficial {
		channel = "release"
	}
	m := &release.Manifest{
		Format: release.ManifestFormat, Product: "drost-sentry", Version: *version, Channel: channel,
		Source: release.Source{Repository: "github.com/drost-ai/sentry", Commit: commit, CommitTime: commitTime, TreeClean: status == ""},
		Build: release.Build{GoVersion: toolchain, Flags: append([]string{"CGO_ENABLED=0", "GOTOOLCHAIN=" + toolchain}, flags...),
			Builder: builder, Reproducible: true},
		Compatibility: release.Compatibility{
			APIVersion:             contract.APIVersion,
			ProfileFormats:         []string{localctl.ProfileFormat, localctl.ProfileFormatV2},
			PlanFormats:            []string{localctl.PlanFormat},
			BboltSchema:            store.SchemaVersion,
			PostgresSchema:         pgcat.SchemaVersion,
			FrontDoorStateFormat:   emergency.FormatAudit,
			PlatformConfigFeatures: platform.ConfigFeatures,
			UpgradeFrom:            splitList(*upgradeFrom),
			MinDockerEngine:        "27.3.1",
			MinCompose:             "2.24.2",
		},
		Publisher: release.Publisher{ID: *publisher, Class: *class, KeyID: signer.KeyID},
	}
	modules := map[string]reviewedModule{}
	for _, mod := range inv.Modules {
		modules[mod.Path+"@"+mod.Version] = mod
	}
	used := map[string]bool{}              // every linked module
	usedBy := map[string]map[string]bool{} // binary -> modules it links
	artifactMods := map[string][]string{}  // artifact name/arch -> modules
	var sbomPackages []spdxPackage
	var sbomRels []spdxRelationship
	docs, err := publicDocs(root)
	if err != nil {
		return err
	}
	licenseText, err := os.ReadFile(filepath.Join(root, "LICENSE"))
	if err != nil {
		return err
	}
	noticeText, err := os.ReadFile(filepath.Join(root, "NOTICE"))
	if err != nil {
		return err
	}
	lic, err := os.ReadFile(filepath.Join(root, "LICENSING.md"))
	if err != nil {
		return err
	}
	for _, arch := range splitList(*archs) {
		bins := map[string][]byte{}
		for _, b := range append(append(append(append([]string{}, cliBinaries...), runtimeBinaries...), edgeBinaries...), sensorBinaries...) {
			outPath := filepath.Join(work, arch, b)
			cmd := exec.Command("go", append(append([]string{"build"}, flags...), "-o", outPath, "./cmd/"+b)...)
			cmd.Dir = root
			cmd.Env = append(filtered(os.Environ()), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, "GOTOOLCHAIN="+toolchain, "GOFLAGS=")
			if msg, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("build %s/%s: %v\n%s", b, arch, err, msg)
			}
			bin, err := os.ReadFile(outPath)
			if err != nil {
				return err
			}
			bins[b] = bin
			bi, err := buildinfo.ReadFile(outPath)
			if err != nil {
				return err
			}
			if bi.GoVersion != toolchain {
				return fmt.Errorf("%s was built with %s, not %s", b, bi.GoVersion, toolchain)
			}
			usedBy[b] = map[string]bool{}
			for _, d := range bi.Deps {
				key := d.Path + "@" + d.Version
				if _, ok := modules[key]; !ok {
					return fmt.Errorf("%s links %s, which deploy/dependencies/inventory.json has not reviewed", b, key)
				}
				used[key], usedBy[b][key] = true, true
			}
		}
		// The notices of exactly the modules an artifact's binaries link.
		noticesFor := func(names []string) ([]release.File, []string, error) {
			set := map[string]bool{}
			for _, n := range names {
				for k := range usedBy[n] {
					set[k] = true
				}
			}
			files, err := collectNotices(root, arch, set, modules, inv)
			mods := make([]string, 0, len(set))
			for k := range set {
				mods = append(mods, k)
			}
			sort.Strings(mods)
			return files, mods, err
		}
		var contents = func(names []string, prefix string) ([]release.File, []release.Content) {
			var files []release.File
			var cs []release.Content
			for _, n := range names {
				files = append(files, release.File{Path: prefix + n, Mode: 0o755, Data: bins[n]})
				cs = append(cs, release.Content{Path: prefix + n, SHA256: sha(bins[n])})
			}
			return files, cs
		}
		// CLI archive.
		cliFiles, cliContents := contents(cliBinaries, "drost-sentry-"+*version+"/bin/")
		// The public documentation, API description, schemas and example
		// applications, so an installation needs nothing but the bundle.
		for _, d := range docs {
			cliFiles = append(cliFiles, release.File{Path: "drost-sentry-" + *version + "/" + d.Path, Mode: 0o644, Data: d.Data})
		}
		cliNotices, cliMods, err := noticesFor(cliBinaries)
		if err != nil {
			return err
		}
		artifactMods["cli/"+arch] = cliMods
		for _, n := range cliNotices {
			cliFiles = append(cliFiles, release.File{Path: "drost-sentry-" + *version + "/" + n.Path, Mode: n.Mode, Data: n.Data})
		}
		var buf bytes.Buffer
		if err := release.WriteTarGz(&buf, cliFiles, commitTime); err != nil {
			return err
		}
		cliName := fmt.Sprintf("drost-sentry-cli_%s_linux_%s.tar.gz", *version, arch)
		if err := add(m, *out, cliName, buf.Bytes(), release.Artifact{Name: "cli", Kind: release.KindCLIArchive, OS: "linux", Arch: arch, Contents: cliContents}); err != nil {
			return err
		}
		// Images.
		for _, img := range []struct {
			name string
			bins []string
		}{{"runtime", runtimeBinaries}, {"edge", edgeBinaries}, {"sensor", sensorBinaries}} {
			files, cs := contents(img.bins, "sentry/")
			imgNotices, imgMods, err := noticesFor(img.bins)
			if err != nil {
				return err
			}
			artifactMods[img.name+"/"+arch] = imgMods
			files = append(append(files,
				release.File{Path: "licenses/LICENSE", Mode: 0o644, Data: licenseText},
				release.File{Path: "licenses/NOTICE", Mode: 0o644, Data: noticeText},
				release.File{Path: "licenses/LICENSING.md", Mode: 0o644, Data: lic},
			), imgNotices...)
			for _, f := range imageTrustFiles {
				files = append(files, f)
				cs = append(cs, release.Content{Path: f.Path, SHA256: sha(f.Data)})
			}
			ref := fmt.Sprintf("drost-sentry-%s:%s-%s", img.name, *version, arch)
			labels := map[string]string{
				"org.opencontainers.image.title":    "drost-sentry-" + img.name,
				"org.opencontainers.image.version":  *version,
				"org.opencontainers.image.revision": commit,
				"org.opencontainers.image.source":   "github.com/drost-ai/sentry",
				"org.opencontainers.image.vendor":   "Trinity Cloud Inc. dba Drost",
				"org.opencontainers.image.licenses": "Apache-2.0",
			}
			var ib bytes.Buffer
			image, err := release.WriteImageArchive(&ib, ref, arch, commitTime, files, labels)
			if err != nil {
				return err
			}
			file := fmt.Sprintf("drost-sentry-%s_%s_linux_%s.oci.tar", img.name, *version, arch)
			if err := add(m, *out, file, ib.Bytes(), release.Artifact{Name: img.name, Kind: release.KindOCIImage, OS: "linux", Arch: arch, Contents: cs, Image: image}); err != nil {
				return err
			}
		}
	}
	// SBOM over every artifact, linked module and shipped trust bundle.
	sbomPackages = append(sbomPackages, publicRootsPackage(inv.PublicRoots))
	for _, a := range m.Artifacts {
		id := "SPDXRef-Artifact-" + a.Name + "-" + a.Arch
		sbomPackages = append(sbomPackages, spdxPackage{SPDXID: id, Name: a.File, VersionInfo: *version, Supplier: "Organization: Trinity Cloud Inc. dba Drost", DownloadLocation: "NOASSERTION",
			LicenseConcluded: "Apache-2.0", LicenseDeclared: "Apache-2.0", Checksums: []spdxChecksum{{Algorithm: "SHA256", Value: a.SHA256}}, CopyrightText: "Copyright 2026 Trinity Cloud Inc. dba Drost"})
		sbomRels = append(sbomRels, spdxRelationship{Element: "SPDXRef-DOCUMENT", Type: "DESCRIBES", Related: id})
		for _, key := range artifactMods[a.Name+"/"+a.Arch] {
			sbomRels = append(sbomRels, spdxRelationship{Element: id, Type: "CONTAINS", Related: modID(key)})
		}
		sbomRels = append(sbomRels, spdxRelationship{Element: id, Type: "CONTAINS", Related: "SPDXRef-Go-stdlib"})
		if a.Kind == release.KindOCIImage {
			sbomRels = append(sbomRels, spdxRelationship{Element: id, Type: "CONTAINS", Related: publicRootsSPDX})
		}
	}
	keys := make([]string, 0, len(used))
	for k := range used {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		path, ver, _ := strings.Cut(key, "@")
		sbomPackages = append(sbomPackages, spdxPackage{SPDXID: modID(key), Name: path, VersionInfo: ver, Supplier: "NOASSERTION",
			DownloadLocation: "https://proxy.golang.org/" + path + "/@v/" + ver + ".zip", LicenseConcluded: concluded(modules[key].License, modules[key].LicenseConcluded), LicenseDeclared: modules[key].License, CopyrightText: "NOASSERTION",
			ExternalRefs: []spdxRef{{Category: "PACKAGE-MANAGER", Type: "purl", Locator: "pkg:golang/" + path + "@" + ver}}})
	}
	sbomPackages = append(sbomPackages, spdxPackage{SPDXID: "SPDXRef-Go-stdlib", Name: "go standard library", VersionInfo: toolchain, Supplier: "Organization: The Go Authors",
		DownloadLocation: "https://go.dev/dl/", LicenseConcluded: concluded(inv.Toolchain.License, inv.Toolchain.LicenseConcluded), LicenseDeclared: inv.Toolchain.License, CopyrightText: "Copyright 2009 The Go Authors"})
	sort.SliceStable(sbomRels, func(i, j int) bool {
		return sbomRels[i].Element+sbomRels[i].Related < sbomRels[j].Element+sbomRels[j].Related
	})
	sbom := spdxDocument{SPDXVersion: "SPDX-2.3", DataLicense: "CC0-1.0", SPDXID: "SPDXRef-DOCUMENT", Name: "drost-sentry-" + *version,
		Namespace: "https://drost.ai/spdx/drost-sentry/" + *version + "/" + commit, CreationInfo: spdxCreation{Created: commitTime.Format(time.RFC3339), Creators: []string{"Tool: drost-sentry scripts/release"}},
		Packages: sbomPackages, Relationships: sbomRels}
	sbomBytes, _ := json.MarshalIndent(sbom, "", "  ")
	if err := addDoc(m, *out, "sbom", "sbom.spdx.json", append(sbomBytes, '\n')); err != nil {
		return err
	}
	if err := addDoc(m, *out, "dependency-inventory", "dependency-inventory.json", inventoryBytes); err != nil {
		return err
	}
	// The third-party components installations run (pinned by digest,
	// with delivery routes and obligations); drostctl installs of this
	// release follow this copy.
	if _, err := deps.Decode(deps.Builtin()); err != nil {
		return err
	}
	if err := addDoc(m, *out, "runtime-dependencies", "runtime-dependencies.json", deps.Builtin()); err != nil {
		return err
	}
	// The SLSA provenance of the artifacts, bound by the signed manifest
	// (and attested separately by the hosted workflow for official
	// releases).
	if err := addDoc(m, *out, release.ProvenanceDocument, release.ProvenanceFile, release.BuildProvenance(m)); err != nil {
		return err
	}
	if err := m.Validate(); err != nil {
		return err
	}
	mb := m.Encode()
	if err := os.WriteFile(filepath.Join(*out, release.ManifestFile), mb, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, release.SignatureFile), signer.Sign(mb), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "publisher-key.pem"), signer.PublicKeyPEM(), 0o644); err != nil {
		return err
	}
	if *policyOut != "" {
		policy := release.TrustPolicy{Format: release.TrustPolicyFormat, RequireCleanTree: false,
			Publishers: []release.TrustedPublisher{signer.TrustedPublisher([]string{*class}, release.ClassNote(*class))}}
		pb, _ := json.MarshalIndent(policy, "", "  ")
		if err := os.WriteFile(*policyOut, append(pb, '\n'), 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("release %s (%s, publisher %s key %s) written to %s\nmanifest sha256 %s\n", *version, *class, *publisher, signer.KeyID, *out, sha(mb))
	if status != "" {
		fmt.Println("warning: the source tree has uncommitted changes; the manifest records tree_clean false")
	}
	return nil
}

//go:embed customer-content.txt
var customerContent string

// publicDocs includes only reviewed, tracked regular files. A directory
// addition or an incomplete checkout cannot silently change the package.
func publicDocs(root string) ([]release.File, error) {
	cmd := exec.Command("git", "ls-files", "-z")
	cmd.Dir = root
	list, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	tracked := map[string]bool{}
	for _, name := range strings.Split(string(list), "\x00") {
		tracked[name] = true
	}
	seen := map[string]bool{}
	var out []release.File
	for _, name := range strings.Split(customerContent, "\n") {
		if name == "" || strings.HasPrefix(name, "#") {
			continue
		}
		if !fs.ValidPath(name) || name == "." || path.Clean(name) != name || seen[name] || !tracked[name] {
			return nil, fmt.Errorf("invalid, duplicate or untracked customer content path %q", name)
		}
		nameOnDisk := filepath.Join(root, filepath.FromSlash(name))
		info, err := os.Lstat(nameOnDisk)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("customer content %s must be a regular file", name)
		}
		data, err := os.ReadFile(nameOnDisk)
		if err != nil {
			return nil, err
		}
		out = append(out, release.File{Path: name, Data: data})
		seen[name] = true
	}
	return out, nil
}

func add(m *release.Manifest, dir, file string, data []byte, a release.Artifact) error {
	if err := os.WriteFile(filepath.Join(dir, file), data, 0o644); err != nil {
		return err
	}
	a.File, a.SHA256, a.Size = file, sha(data), int64(len(data))
	m.Artifacts = append(m.Artifacts, a)
	return nil
}

func addDoc(m *release.Manifest, dir, name, file string, data []byte) error {
	if err := os.WriteFile(filepath.Join(dir, file), data, 0o644); err != nil {
		return err
	}
	m.Documents = append(m.Documents, release.Document{Name: name, File: file, SHA256: sha(data)})
	return nil
}

var noticeName = regexp.MustCompile(`(?i)^(licen[cs]e|notice|copying|copyright|patents)(\.(txt|md))?$`)

// collectNotices copies the license and notice files of every linked
// module (from the module cache, at the exact version) and of the Go
// distribution into licenses/.
func collectNotices(root, arch string, used map[string]bool, modules map[string]reviewedModule, inv inventory) ([]release.File, error) {
	var files []release.File
	goRoot := exec.Command("go", "env", "GOROOT")
	goRoot.Dir = root
	goRoot.Env = append(filtered(os.Environ()), "GOTOOLCHAIN="+toolchain)
	goroot, err := goRoot.Output()
	if err != nil {
		return nil, err
	}
	goDir := strings.TrimSpace(string(goroot))
	goLicense, err := os.ReadFile(filepath.Join(goDir, "LICENSE"))
	if err != nil {
		return nil, fmt.Errorf("Go distribution LICENSE: %w", err)
	}
	files = append(files, release.File{Path: "licenses/go/LICENSE", Mode: 0o644, Data: goLicense})
	if inv.Toolchain.PatentsSHA256 != "" {
		patents, err := os.ReadFile(filepath.Join(goDir, "PATENTS"))
		if err != nil {
			return nil, err
		}
		if sha(patents) != inv.Toolchain.PatentsSHA256 {
			return nil, fmt.Errorf("Go distribution PATENTS differs from the reviewed digest")
		}
		files = append(files, release.File{Path: "licenses/go/PATENTS", Mode: 0o644, Data: patents})
	}
	files, err = appendSourceNotices(files, goDir, "licenses/go", arch, inv.Toolchain.SourceNotices)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(used))
	for k := range used {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		cmd := exec.Command("go", "mod", "download", "-json", key)
		cmd.Dir = root
		cmd.Env = goRoot.Env
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("module %s: %w", key, err)
		}
		var info struct{ Dir string }
		if err := json.Unmarshal(out, &info); err != nil || info.Dir == "" {
			return nil, fmt.Errorf("module %s has no directory", key)
		}
		notices, err := moduleNotices(info.Dir, key, modules[key].AdditionalNotices)
		if err != nil {
			return nil, err
		}
		files = append(files, notices...)
		files, err = appendSourceNotices(files, info.Dir, "licenses/"+strings.ReplaceAll(key, "/", "_"), arch, modules[key].SourceNotices)
		if err != nil {
			return nil, err
		}
	}
	return files, nil
}

// moduleNotices includes the module's own notices and the reviewed notices
// for code it incorporates from other projects. Keep their upstream paths.
func moduleNotices(dir, key string, additional []release.Content) ([]release.File, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, err
	}
	var members []release.Content
	for _, entry := range entries {
		if !entry.IsDir() && noticeName.MatchString(entry.Name()) {
			members = append(members, release.Content{Path: entry.Name()})
		}
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("module %s ships no license file at its root", key)
	}
	for _, notice := range additional {
		if !fs.ValidPath(notice.Path) || !strings.Contains(notice.Path, "/") || !noticeName.MatchString(path.Base(notice.Path)) || notice.SHA256 == "" {
			return nil, fmt.Errorf("invalid additional notice %q for %s", notice.Path, key)
		}
	}
	prefix := "licenses/" + strings.ReplaceAll(key, "/", "_") + "/"
	var files []release.File
	seen := make(map[string]bool, len(members)+len(additional))
	for _, member := range append(members, additional...) {
		if seen[member.Path] {
			return nil, fmt.Errorf("duplicate notice %s in %s", member.Path, key)
		}
		seen[member.Path] = true
		st, err := root.Lstat(filepath.FromSlash(member.Path))
		if err != nil {
			return nil, err
		}
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("%s notice %s is not a regular file", key, member.Path)
		}
		data, err := root.ReadFile(filepath.FromSlash(member.Path))
		if err != nil {
			return nil, fmt.Errorf("read %s notice %s: %w", key, member.Path, err)
		}
		if member.SHA256 != "" && sha(data) != member.SHA256 {
			return nil, fmt.Errorf("%s notice %s differs from its reviewed digest", key, member.Path)
		}
		files = append(files, release.File{Path: prefix + member.Path, Mode: 0o644, Data: data})
	}
	return files, nil
}

func repoRoot() (string, error) {
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	return strings.TrimSpace(string(out)), err
}

func git(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

func filtered(env []string) []string {
	var out []string
	for _, kv := range env {
		if strings.HasPrefix(kv, "GOOS=") || strings.HasPrefix(kv, "GOARCH=") || strings.HasPrefix(kv, "CGO_ENABLED=") || strings.HasPrefix(kv, "GOFLAGS=") || strings.HasPrefix(kv, "GOTOOLCHAIN=") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}

func sha(b []byte) string { return release.SHA256Hex(b) }

// builderID names the kind of host that built the release without
// identifying the host itself.
func builderID() string { return "local:" + runtime.GOOS + "/" + runtime.GOARCH }

func modID(key string) string {
	r := strings.NewReplacer("/", "-", "@", "-", ".", "-", "+", "-", "_", "-")
	return "SPDXRef-Module-" + r.Replace(key)
}

type spdxDocument struct {
	SPDXVersion   string             `json:"spdxVersion"`
	DataLicense   string             `json:"dataLicense"`
	SPDXID        string             `json:"SPDXID"`
	Name          string             `json:"name"`
	Namespace     string             `json:"documentNamespace"`
	CreationInfo  spdxCreation       `json:"creationInfo"`
	Packages      []spdxPackage      `json:"packages"`
	Relationships []spdxRelationship `json:"relationships"`
}

type spdxCreation struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

type spdxPackage struct {
	SPDXID           string         `json:"SPDXID"`
	Name             string         `json:"name"`
	VersionInfo      string         `json:"versionInfo"`
	Supplier         string         `json:"supplier"`
	DownloadLocation string         `json:"downloadLocation"`
	LicenseConcluded string         `json:"licenseConcluded"`
	LicenseDeclared  string         `json:"licenseDeclared"`
	CopyrightText    string         `json:"copyrightText"`
	Checksums        []spdxChecksum `json:"checksums,omitempty"`
	ExternalRefs     []spdxRef      `json:"externalRefs,omitempty"`
}

type spdxChecksum struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"checksumValue"`
}

type spdxRef struct {
	Category string `json:"referenceCategory"`
	Type     string `json:"referenceType"`
	Locator  string `json:"referenceLocator"`
}

type spdxRelationship struct {
	Element string `json:"spdxElementId"`
	Type    string `json:"relationshipType"`
	Related string `json:"relatedSpdxElement"`
}
