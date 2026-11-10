package localctl

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/drost-ai/sentry/internal/seal"
)

const composeBuildReceiptFormat = "drost.sentry.compose-build-receipt.v1"

type composeBuildInputs struct {
	Installation string `json:"installation"`
	Project      string `json:"project"`
	Root         string `json:"root"`
	Dockerfile   string `json:"dockerfile_sha256"`
	Context      string `json:"context_sha256"`
}
type composeBuildReceipt struct {
	Format    string             `json:"format"`
	Inputs    composeBuildInputs `json:"inputs"`
	Image     string             `json:"image_id"`
	Reference string             `json:"retained_build_reference"`
	KeyID     string             `json:"key_id"`
	MAC       string             `json:"mac"`
}

// Tests replace this boundary, never the artifact validation around it.
var buildComposeRuntime = func(p *Profile, manifest string, out io.Writer) error {
	return composeProjectRun(p.composeProject(), manifest, out, "build", "platform")
}

func buildReceiptMAC(r composeBuildReceipt, key *seal.Key) string {
	r.MAC = ""
	b, _ := json.Marshal(r)
	h := hmac.New(sha256.New, key.Subkey(seal.PurposeMAC))
	h.Write([]byte(composeBuildReceiptFormat + "\x00"))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func (p *Profile) reviewedComposeBuildInputs() (composeBuildInputs, error) {
	owned, err := LoadOwned(p)
	if err != nil {
		return composeBuildInputs{}, err
	}
	if owned.Format != OwnedFormat || owned.Installation != p.Installation || owned.Mode != p.Mode || owned.ProfileDigest != p.Digest() {
		return composeBuildInputs{}, ErrPlanDrift
	}
	plan, err := BuildPlan(p)
	if err != nil {
		return composeBuildInputs{}, err
	}
	if err := checkArtifacts(owned, plan); err != nil {
		return composeBuildInputs{}, err
	}
	if _, err := p.reviewedComposeManifest(); err != nil {
		return composeBuildInputs{}, err
	}
	root, err := canonicalOperationRoot(p)
	if err != nil {
		return composeBuildInputs{}, err
	}
	d, c := plan.Artifacts["dockerfile"], plan.Artifacts["build-context"]
	if !artifactDigestRE.MatchString(d) || !artifactDigestRE.MatchString(c) {
		return composeBuildInputs{}, errors.New("missing reviewed Compose build inputs")
	}
	return composeBuildInputs{p.Installation, p.composeProject(), root, d, c}, nil
}

func (p *Profile) blockComposeRebuildWhileLive() error {
	u, err := loadCatalogUpgrade(p)
	if err != nil {
		return err
	}
	if u != nil && u.Phase != "complete" {
		return errors.New("runtime build provenance is unavailable during an unfinished catalog upgrade; restore the admitted artifact")
	}
	_, running, err := p.ownedPlatform()
	if err != nil {
		return err
	}
	if running {
		return errors.New("runtime build provenance is unavailable while the owned platform is running; restore the retained image or stop this engineering installation before rebuilding")
	}
	return nil
}

// Called under the profile operation lock. A unique build reference captures
// the result; neither shared tags nor this receipt authorize catalog changes.
func (p *Profile) composeBuiltRuntime(out io.Writer) (string, error) {
	if p.customer() || !p.composePostgres() {
		return "", errors.New("local build receipt requires an engineering Compose PostgreSQL profile")
	}
	inputs, err := p.reviewedComposeBuildInputs()
	if err != nil {
		return "", err
	}
	key, err := seal.LoadKeyFile(filepath.Join(p.Layout().SecretsPlatform, "platform.key"))
	if err != nil {
		return "", err
	}
	dir := filepath.Join(inputs.Root, "upgrade-artifacts")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return "", errors.New("invalid runtime artifact directory")
	}
	b, _ := json.Marshal(inputs)
	path := filepath.Join(dir, "built-runtime-"+sha256Hex(b)+".json")
	_, statErr := os.Lstat(path)
	if statErr == nil {
		r, err := readComposeBuildReceipt(path, inputs, key)
		if err != nil {
			return "", err
		}
		if r.Inputs != inputs {
			return "", errors.New("runtime build input receipt differs")
		}
		got, lookupErr := upgradeDocker("image", "inspect", "--format", "{{.Id}}", r.Image)
		if lookupErr == nil {
			if strings.TrimSpace(string(got)) != r.Image {
				return "", errors.New("runtime image identity differs from its build receipt")
			}
			retained, err := upgradeDocker("image", "inspect", "--format", "{{.Id}}", r.Reference)
			if err != nil {
				return "", fmt.Errorf("retained runtime reference is unavailable; restore the admitted image reference: %w", err)
			}
			if strings.TrimSpace(string(retained)) != r.Image {
				return "", errors.New("retained runtime reference identifies different content; nothing was retagged")
			}
			after, err := p.reviewedComposeBuildInputs()
			if err != nil {
				return "", err
			}
			if after != inputs {
				return "", ErrArtifactDrift
			}
			return r.Image, nil
		}
		if !strings.Contains(strings.ToLower(lookupErr.Error()), "no such image") {
			return "", lookupErr
		}
		if err := p.blockComposeRebuildWhileLive(); err != nil {
			return "", err
		}
	} else if !errors.Is(statErr, fs.ErrNotExist) {
		return "", statErr
	} else {
		// A new source version can have a live previous image and a different
		// authenticated receipt. Missing all provenance while live is refused.
		u, err := loadCatalogUpgrade(p)
		if err != nil {
			return "", err
		}
		if u != nil && u.Phase != "complete" {
			return "", errors.New("finish the admitted catalog upgrade before building another runtime")
		}
		c, live, err := p.ownedPlatform()
		if err != nil {
			return "", err
		}
		if live {
			prior, err := priorComposeBuildBindsImage(dir, c.Image, inputs, key)
			if err != nil {
				return "", err
			}
			if !prior {
				return "", errors.New("serving platform has no authenticated previous build provenance; stop this engineering installation before its first retained build")
			}
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	op := hex.EncodeToString(nonce[:])
	reference := inputs.Project + "-build:" + op
	raw, err := p.reviewedComposeManifest()
	if err != nil {
		return "", err
	}
	var manifest composeManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return "", err
	}
	svc, ok := manifest.Services["platform"]
	if !ok || svc.Build == nil {
		return "", errors.New("missing reviewed platform build")
	}
	svc.Image = reference
	manifest.Services["platform"] = svc
	buildFile := filepath.Join(dir, "build-"+op+".json")
	if err := writeFile(buildFile, renderJSON(manifest), 0600, false); err != nil {
		return "", err
	}
	if err := buildComposeRuntime(p, buildFile, out); err != nil {
		return "", err
	}
	got, err := upgradeDocker("image", "inspect", "--format", "{{.Id}}", reference)
	if err != nil {
		return "", err
	}
	image := strings.TrimSpace(string(got))
	if !validComposeImageID(image) {
		return "", errors.New("built runtime has no immutable image identity")
	}
	after, err := p.reviewedComposeBuildInputs()
	if err != nil {
		return "", err
	}
	if after != inputs {
		return "", ErrArtifactDrift
	}
	r := composeBuildReceipt{Format: composeBuildReceiptFormat, Inputs: inputs, Image: image, Reference: reference, KeyID: key.ID()}
	r.MAC = buildReceiptMAC(r, key)
	if err := writeFile(path, renderJSON(r), 0600, true); err != nil {
		return "", err
	}
	fmt.Fprintln(out, "  built and retained reviewed runtime", image)
	return image, nil
}

func (p *Profile) reviewedComposeManifest() ([]byte, error) {
	actual, err := os.ReadFile(composeFile(p))
	if err != nil {
		return nil, err
	}
	expected := renderComposeManifest(p)
	if p.customer() {
		expected, err = renderCustomerRuntime(p)
		if err != nil {
			return nil, err
		}
	}
	if !bytes.Equal(actual, expected) {
		return nil, fmt.Errorf("%w: generated Compose manifest differs from reviewed profile", ErrArtifactDrift)
	}
	return expected, nil
}

func readComposeBuildReceipt(path string, scope composeBuildInputs, key *seal.Key) (composeBuildReceipt, error) {
	var r composeBuildReceipt
	info, err := os.Lstat(path)
	if err != nil {
		return r, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 16384 {
		return r, errors.New("invalid runtime build receipt permissions, size or type")
	}
	f, err := os.Open(path)
	if err != nil {
		return r, err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 16385))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return r, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return r, errors.New("trailing runtime build receipt data")
	}
	b, _ := json.Marshal(r.Inputs)
	if r.Format != composeBuildReceiptFormat || r.KeyID != key.ID() || r.Inputs.Installation != scope.Installation || r.Inputs.Project != scope.Project || r.Inputs.Root != scope.Root || !artifactDigestRE.MatchString(r.Inputs.Dockerfile) || !artifactDigestRE.MatchString(r.Inputs.Context) || filepath.Base(path) != "built-runtime-"+sha256Hex(b)+".json" || !validComposeImageID(r.Image) || !strings.HasPrefix(r.Reference, scope.Project+"-build:") || !hmac.Equal([]byte(r.MAC), []byte(buildReceiptMAC(r, key))) {
		return r, errors.New("runtime build receipt authentication or scope failed")
	}
	return r, nil
}

func priorComposeBuildBindsImage(dir, image string, current composeBuildInputs, key *seal.Key) (bool, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "built-runtime-*.json"))
	if err != nil {
		return false, err
	}
	for _, path := range paths {
		r, err := readComposeBuildReceipt(path, current, key)
		if err != nil {
			return false, err
		}
		if r.Image == image && r.Inputs != current {
			return true, nil
		}
	}
	return false, nil
}

func validComposeImageID(id string) bool {
	return strings.HasPrefix(id, "sha256:") && len(id) == 71 && artifactDigestRE.MatchString(strings.TrimPrefix(id, "sha256:"))
}

// Configuration is independent of executable provenance. Compose must
// recreate a service whose bind-mounted inputs changed, without rebuilding
// unchanged code or recreating an unchanged serving platform.
func (p *Profile) pinComposeRuntimeInputs(path string) (string, error) {
	return p.pinComposeServiceInputs(path, "platform", "gateway")
}

func (p *Profile) pinComposeServiceInputs(path string, names ...string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var m composeManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", err
	}
	for _, name := range names {
		if name != "platform" && name != "gateway" {
			return "", errors.New("unknown runtime service input scope")
		}
		svc, ok := m.Services[name]
		if !ok {
			continue
		}
		d, err := p.composeServiceInputs(name)
		if err != nil {
			return "", err
		}
		if svc.Labels == nil {
			svc.Labels = map[string]string{}
		}
		svc.Labels["ai.drost.sentry.config-sha256"] = d
		m.Services[name] = svc
	}
	data := renderJSON(m)
	dst := filepath.Join(p.Layout().Root, "upgrade-artifacts", "runtime-inputs-"+sha256Hex(data)+".json")
	if err := writeFile(dst, data, 0600, true); err != nil {
		return "", err
	}
	return dst, nil
}

func (p *Profile) composeServiceInputs(name string) (string, error) {
	key, err := seal.LoadKeyFile(filepath.Join(p.Layout().SecretsPlatform, "platform.key"))
	if err != nil {
		return "", err
	}
	h := hmac.New(sha256.New, key.Subkey(seal.PurposeMAC))
	h.Write([]byte("drost.sentry.runtime-service-inputs.v1\x00" + name + "\x00"))
	d, err := fileDigest(filepath.Join(p.Layout().Config, name+".json"))
	if err != nil {
		return "", err
	}
	fmt.Fprintln(h, d)
	secrets := p.Layout().SecretsPlatform
	if name == "gateway" {
		secrets = p.Layout().SecretsGateway
	}
	err = filepath.WalkDir(secrets, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("runtime secret input is not a regular file")
		}
		d, err := fileDigest(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(secrets, path)
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%s\x00%o\x00%s\n", rel, info.Mode().Perm(), d)
		return nil
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
