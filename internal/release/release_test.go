package release

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// noProvenance makes testRelease omit the build provenance document.
var noProvenance bool

// testRelease writes a small signed release to dir and returns the trust
// policy that accepts it.
func testRelease(t *testing.T, dir string, class string, mutate func(*Manifest)) (*TrustPolicy, *Signer) {
	t.Helper()
	keyPath := filepath.Join(t.TempDir(), "publisher.key")
	if err := GenerateSigningKey(keyPath); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSigner(keyPath, "local-evaluation")
	if err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	m := &Manifest{Format: ManifestFormat, Product: "drost-sentry", Version: "0.4.0-test.1", Channel: "evaluation",
		Source:    Source{Repository: "github.com/drost-ai/sentry", Commit: strings.Repeat("a", 40), CommitTime: created, TreeClean: true},
		Build:     Build{GoVersion: "go1.27.3", Builder: Builder{Kind: "local", ID: "test"}},
		Publisher: Publisher{ID: "local-evaluation", Class: class, KeyID: s.KeyID}}
	for _, arch := range []string{"amd64", "arm64"} {
		var cli bytes.Buffer
		if err := WriteTarGz(&cli, []File{{Path: "drost-sentry/bin/drostctl", Mode: 0o755, Data: []byte("cli-" + arch)}}, created); err != nil {
			t.Fatal(err)
		}
		write := func(name, file string, data []byte, img *Image) {
			os.WriteFile(filepath.Join(dir, file), data, 0o644)
			m.Artifacts = append(m.Artifacts, Artifact{Name: name, Kind: map[bool]string{true: KindOCIImage, false: KindCLIArchive}[img != nil], OS: "linux", Arch: arch,
				File: file, SHA256: SHA256Hex(data), Size: int64(len(data)), Image: img, Contents: []Content{{Path: "bin/x", SHA256: SHA256Hex(data)}}})
		}
		write("cli", "cli_"+arch+".tar.gz", cli.Bytes(), nil)
		for _, name := range []string{"runtime", "edge"} {
			var ib bytes.Buffer
			img, err := WriteImageArchive(&ib, "drost-sentry-"+name+":test-"+arch, arch, created, []File{{Path: "sentry/" + name, Mode: 0o755, Data: []byte(name + arch)}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			write(name, name+"_"+arch+".oci.tar", ib.Bytes(), img)
		}
	}
	os.WriteFile(filepath.Join(dir, "sbom.spdx.json"), []byte("{}\n"), 0o644)
	m.Documents = []Document{{Name: "sbom", File: "sbom.spdx.json", SHA256: SHA256Hex([]byte("{}\n"))}}
	if mutate != nil {
		mutate(m)
	}
	if _, ok := m.Document(ProvenanceDocument); !ok && !noProvenance {
		prov := BuildProvenance(m)
		os.WriteFile(filepath.Join(dir, ProvenanceFile), prov, 0o644)
		m.Documents = append(m.Documents, Document{Name: ProvenanceDocument, File: ProvenanceFile, SHA256: SHA256Hex(prov)})
	}
	mb := m.Encode()
	os.WriteFile(filepath.Join(dir, ManifestFile), mb, 0o644)
	os.WriteFile(filepath.Join(dir, SignatureFile), s.Sign(mb), 0o644)
	return &TrustPolicy{Format: TrustPolicyFormat, Publishers: []TrustedPublisher{s.TrustedPublisher([]string{ClassLocalTest}, "test")}}, s
}

func TestVerifiedReleaseIsLabeledEvaluation(t *testing.T) {
	dir := t.TempDir()
	policy, _ := testRelease(t, dir, ClassLocalTest, nil)
	_, rep, err := VerifyDir(dir, "arm64", policy)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Official || rep.Class != ClassLocalTest || !strings.Contains(rep.ClassNote, "not an official") || len(rep.Verified) != 5 {
		t.Fatalf("report %+v", rep)
	}
	if !strings.Contains(rep.Provenance, "SLSA v1 provenance consistent") || !strings.Contains(rep.Attestation, "no hosted attestation") || rep.Builder != "local:test" {
		t.Fatalf("provenance %q attestation %q builder %q", rep.Provenance, rep.Attestation, rep.Builder)
	}
	// A builder allow-list that names this builder accepts it.
	policy.Publishers[0].Builders = []string{"local:*"}
	policy.RequireProvenance = true
	if _, _, err := VerifyDir(dir, "arm64", policy); err != nil {
		t.Fatalf("allowed builder: %v", err)
	}
}

// E04-A05: refused before anything is executed or loaded.
func TestReleaseRefusals(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, dir string) *TrustPolicy
		arch  string
		want  string
	}{
		{"modified artifact", func(t *testing.T, dir string) *TrustPolicy {
			p, _ := testRelease(t, dir, ClassLocalTest, nil)
			f, _ := os.OpenFile(filepath.Join(dir, "runtime_amd64.oci.tar"), os.O_WRONLY|os.O_APPEND, 0)
			f.Write([]byte{0})
			f.Close()
			return p
		}, "amd64", "does not match the signed manifest"},
		{"modified manifest", func(t *testing.T, dir string) *TrustPolicy {
			p, _ := testRelease(t, dir, ClassLocalTest, nil)
			mb, _ := os.ReadFile(filepath.Join(dir, ManifestFile))
			os.WriteFile(filepath.Join(dir, ManifestFile), bytes.Replace(mb, []byte("0.4.0-test.1"), []byte("0.4.0-test.2"), 1), 0o644)
			return p
		}, "amd64", "signature does not verify"},
		{"untrusted publisher", func(t *testing.T, dir string) *TrustPolicy {
			testRelease(t, dir, ClassLocalTest, nil)
			other, _ := testRelease(t, t.TempDir(), ClassLocalTest, nil)
			return other
		}, "amd64", "does not trust"},
		{"class not allowed", func(t *testing.T, dir string) *TrustPolicy {
			p, _ := testRelease(t, dir, ClassCustomerBuilt, nil)
			return p
		}, "amd64", "not allowed"},
		{"official from a local builder", func(t *testing.T, dir string) *TrustPolicy {
			p, _ := testRelease(t, dir, ClassOfficial, nil)
			p.Publishers[0].Classes = []string{ClassOfficial}
			return p
		}, "amd64", "official release must come from hosted CI"},
		{"wrong architecture", func(t *testing.T, dir string) *TrustPolicy {
			p, _ := testRelease(t, dir, ClassLocalTest, func(m *Manifest) {
				var keep []Artifact
				for _, a := range m.Artifacts {
					if a.Arch == "amd64" {
						keep = append(keep, a)
					}
				}
				m.Artifacts = keep
			})
			return p
		}, "arm64", "for linux/arm64"},
		{"unsupported platform in manifest", func(t *testing.T, dir string) *TrustPolicy {
			p, _ := testRelease(t, dir, ClassLocalTest, func(m *Manifest) { m.Artifacts[0].Arch = "riscv64" })
			return p
		}, "amd64", "releases are linux/amd64 and linux/arm64"},
		{"unknown manifest field", func(t *testing.T, dir string) *TrustPolicy {
			p, s := testRelease(t, dir, ClassLocalTest, nil)
			mb, _ := os.ReadFile(filepath.Join(dir, ManifestFile))
			var m map[string]any
			json.Unmarshal(mb, &m)
			m["install_script"] = "curl | sh"
			nb, _ := json.Marshal(m)
			os.WriteFile(filepath.Join(dir, ManifestFile), nb, 0o644)
			os.WriteFile(filepath.Join(dir, SignatureFile), s.Sign(nb), 0o644)
			return p
		}, "amd64", "unknown field"},
		{"path traversal file name", func(t *testing.T, dir string) *TrustPolicy {
			p, _ := testRelease(t, dir, ClassLocalTest, func(m *Manifest) { m.Documents[0].File = "../sbom.spdx.json" })
			return p
		}, "amd64", "document"},
		{"disallowed commit", func(t *testing.T, dir string) *TrustPolicy {
			p, _ := testRelease(t, dir, ClassLocalTest, nil)
			p.AllowedCommits = []string{strings.Repeat("b", 40)}
			return p
		}, "amd64", "not allowed by the trust policy"},
		{"corrupted provenance", func(t *testing.T, dir string) *TrustPolicy {
			p, _ := testRelease(t, dir, ClassLocalTest, nil)
			data, _ := os.ReadFile(filepath.Join(dir, ProvenanceFile))
			os.WriteFile(filepath.Join(dir, ProvenanceFile), bytes.Replace(data, []byte("gitCommit"), []byte("gitcommit"), 1), 0o644)
			return p
		}, "amd64", "does not match the signed manifest"},
		{"provenance inconsistent with the manifest", func(t *testing.T, dir string) *TrustPolicy {
			p, s := testRelease(t, dir, ClassLocalTest, nil)
			// The publisher signed provenance naming another artifact
			// digest: refused although every signature verifies.
			mb, _ := os.ReadFile(filepath.Join(dir, ManifestFile))
			m, _ := DecodeManifest(mb)
			var st Statement
			data, _ := os.ReadFile(filepath.Join(dir, ProvenanceFile))
			json.Unmarshal(data, &st)
			st.Subject[0].Digest["sha256"] = strings.Repeat("0", 64)
			data, _ = json.Marshal(st)
			os.WriteFile(filepath.Join(dir, ProvenanceFile), data, 0o644)
			for i := range m.Documents {
				if m.Documents[i].Name == ProvenanceDocument {
					m.Documents[i].SHA256 = SHA256Hex(data)
				}
			}
			mb = m.Encode()
			os.WriteFile(filepath.Join(dir, ManifestFile), mb, 0o644)
			os.WriteFile(filepath.Join(dir, SignatureFile), s.Sign(mb), 0o644)
			return p
		}, "amd64", "does not match the manifest's artifact"},
		{"untrusted builder", func(t *testing.T, dir string) *TrustPolicy {
			p, _ := testRelease(t, dir, ClassLocalTest, nil)
			p.Publishers[0].Builders = []string{"hosted-ci:https://github.com/drost-ai/sentry/.github/workflows/release.yml@refs/heads/main*"}
			return p
		}, "amd64", "which the trust policy does not trust for publisher"},
		{"provenance required and absent", func(t *testing.T, dir string) *TrustPolicy {
			noProvenance = true
			defer func() { noProvenance = false }()
			p, _ := testRelease(t, dir, ClassLocalTest, nil)
			p.RequireProvenance = true
			return p
		}, "amd64", "requires build provenance"},
		{"modified tree refused", func(t *testing.T, dir string) *TrustPolicy {
			p, _ := testRelease(t, dir, ClassLocalTest, func(m *Manifest) { m.Source.TreeClean = false })
			p.RequireCleanTree = true
			return p
		}, "amd64", "modified source tree"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			policy := tc.setup(t, dir)
			_, _, err := VerifyDir(dir, tc.arch, policy)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestTrustPolicyDecoding(t *testing.T) {
	dir := t.TempDir()
	policy, _ := testRelease(t, dir, ClassLocalTest, nil)
	good, _ := json.Marshal(policy)
	if _, err := DecodeTrustPolicy(good); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*TrustPolicy){
		"wrong key id": func(p *TrustPolicy) { p.Publishers[0].KeyID = "rk_0000000000000000" },
		"no class":     func(p *TrustPolicy) { p.Publishers[0].Classes = nil },
		"bad class":    func(p *TrustPolicy) { p.Publishers[0].Classes = []string{"anything"} },
		"format":       func(p *TrustPolicy) { p.Format = "x" },
	} {
		var p TrustPolicy
		json.Unmarshal(good, &p)
		mutate(&p)
		data, _ := json.Marshal(p)
		if _, err := DecodeTrustPolicy(data); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestArchivesAreDeterministic(t *testing.T) {
	created := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	files := []File{{Path: "b/x", Mode: 0o755, Data: []byte("x")}, {Path: "a/y", Mode: 0o644, Data: []byte("y")}}
	var a, b bytes.Buffer
	WriteTarGz(&a, files, created)
	WriteTarGz(&b, []File{files[1], files[0]}, created)
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("tar.gz depends on input order")
	}
	var c, d bytes.Buffer
	i1, _ := WriteImageArchive(&c, "x:1", "amd64", created, files, map[string]string{"k": "v"})
	i2, _ := WriteImageArchive(&d, "x:1", "amd64", created, files, map[string]string{"k": "v"})
	if !bytes.Equal(c.Bytes(), d.Bytes()) || i1.ConfigDigest != i2.ConfigDigest {
		t.Fatal("image archive is not deterministic")
	}
}

func FuzzDecodeManifest(f *testing.F) {
	dir := f.TempDir()
	keyPath := filepath.Join(dir, "k")
	GenerateSigningKey(keyPath)
	m := Manifest{Format: ManifestFormat, Product: "drost-sentry", Version: "1.0.0", Source: Source{Commit: strings.Repeat("a", 40)},
		Publisher: Publisher{ID: "p", Class: ClassLocalTest}, Artifacts: []Artifact{{Name: "cli", Kind: KindCLIArchive, OS: "linux", Arch: "amd64", File: "c.tgz", SHA256: strings.Repeat("0", 64), Size: 1}}}
	f.Add(m.Encode())
	f.Add([]byte(`{"format":"drost.sentry.release-manifest.v1"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := DecodeManifest(data)
		if err == nil {
			for _, a := range got.Artifacts {
				if strings.Contains(a.File, "/") || strings.Contains(a.File, "..") || (a.Arch != "amd64" && a.Arch != "arm64") {
					t.Fatalf("accepted artifact %+v", a)
				}
			}
		}
	})
}

// E04-A05 with the real engine: a verified release loads and its images
// are checked; a tampered archive is refused before docker sees it.
func TestLoadImagesWithDocker(t *testing.T) {
	if testing.Short() {
		t.Skip("docker")
	}
	arch, err := exec.Command("docker", "version", "--format", "{{.Server.Arch}}").Output()
	if err != nil {
		t.Skip("docker engine not available")
	}
	engine := strings.TrimSpace(string(arch))
	dir := t.TempDir()
	policy, _ := testRelease(t, dir, ClassLocalTest, nil)
	t.Cleanup(func() {
		exec.Command("docker", "image", "rm", "drost-sentry-runtime:test-"+engine, "drost-sentry-edge:test-"+engine).Run()
	})
	_, loaded, err := LoadImages(context.Background(), dir, engine, policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 2 || loaded[0].Architecture != engine {
		t.Fatalf("loaded %+v", loaded)
	}
	exec.Command("docker", "image", "rm", "drost-sentry-runtime:test-"+engine, "drost-sentry-edge:test-"+engine).Run()
	f, _ := os.OpenFile(filepath.Join(dir, "edge_"+engine+".oci.tar"), os.O_WRONLY|os.O_APPEND, 0)
	f.Write([]byte("x"))
	f.Close()
	if _, _, err := LoadImages(context.Background(), dir, engine, policy); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("tampered release: %v", err)
	}
	if out, err := exec.Command("docker", "image", "inspect", "drost-sentry-runtime:test-"+engine).CombinedOutput(); err == nil {
		t.Fatalf("an image was loaded from a release that failed verification: %s", out)
	}
}

// A Docker engine's image ID identifies a released image by its
// configuration digest (classic image store) or its manifest digest
// (containerd image store, contract 2026-11-16.1), and nothing else.
func TestImageIdentifiesEngineIDsOnEitherStore(t *testing.T) {
	img := Image{ConfigDigest: "sha256:" + strings.Repeat("c", 64), ManifestDigest: "sha256:" + strings.Repeat("m", 64)}
	for id, want := range map[string]bool{img.ConfigDigest: true, img.ManifestDigest: true, "sha256:" + strings.Repeat("x", 64): false, "": false} {
		if got := img.Identifies(id); got != want {
			t.Errorf("Identifies(%q) = %v", id, got)
		}
	}
	if (Image{}).Identifies("") {
		t.Fatal("an empty image identifies an empty ID")
	}
}
