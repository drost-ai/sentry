package release

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// LoadedImage reports one image loaded into the local Docker engine.
type LoadedImage struct {
	Name         string   `json:"name"`
	Reference    string   `json:"reference"`
	ImageID      string   `json:"image_id"`
	Architecture string   `json:"architecture"`
	DiffIDs      []string `json:"diff_ids"`
}

// inspectImage reads what the engine holds under ref.
func inspectImage(ctx context.Context, ref string) (*LoadedImage, error) {
	out, err := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{json .}}", ref).Output()
	if err != nil {
		return nil, fmt.Errorf("docker image inspect %s: %w", ref, err)
	}
	var info struct {
		ID           string `json:"Id"`
		Architecture string `json:"Architecture"`
		Os           string `json:"Os"`
		RootFS       struct {
			Layers []string `json:"Layers"`
		} `json:"RootFS"`
	}
	if err := json.Unmarshal(out, &info); err != nil {
		return nil, err
	}
	return &LoadedImage{Reference: ref, ImageID: info.ID, Architecture: info.Architecture, DiffIDs: info.RootFS.Layers}, nil
}

// CheckImage confirms the engine's image under the artifact's reference is
// exactly the released one: its ID is the config digest (classic image
// store) or the manifest digest (containerd image store), its layers are
// the released diff IDs and its architecture matches.
func CheckImage(ctx context.Context, a Artifact) (*LoadedImage, error) {
	got, err := inspectImage(ctx, a.Image.Reference)
	if err != nil {
		return nil, err
	}
	got.Name = a.Name
	if got.ImageID != a.Image.ConfigDigest && got.ImageID != a.Image.ManifestDigest {
		return got, fmt.Errorf("image %s is %s, not the released %s", a.Image.Reference, got.ImageID, a.Image.ConfigDigest)
	}
	if got.Architecture != a.Arch || strings.Join(got.DiffIDs, ",") != strings.Join(a.Image.DiffIDs, ",") {
		return got, fmt.Errorf("image %s layers or architecture differ from the release", a.Image.Reference)
	}
	return got, nil
}

// LoadImages verifies the release in dir under policy, then loads its
// images for arch into the local Docker engine and checks each loaded
// image. Nothing is loaded unless the whole release verified, and an
// image whose archive does not match the signed manifest is never passed
// to docker.
func LoadImages(ctx context.Context, dir, arch string, policy *TrustPolicy) (*Report, []LoadedImage, error) {
	v, rep, err := VerifyDir(dir, arch, policy)
	if err != nil {
		return rep, nil, err
	}
	var loaded []LoadedImage
	for _, a := range v.Manifest.Artifacts {
		if a.Kind != KindOCIImage || a.Arch != arch {
			continue
		}
		// Check the file again right before loading it.
		if err := CheckFile(dir, a.File, a.SHA256, a.Size); err != nil {
			return rep, loaded, err
		}
		if existing, err := CheckImage(ctx, a); err == nil {
			loaded = append(loaded, *existing)
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		cmd := exec.CommandContext(cctx, "docker", "load", "-i", filepath.Join(dir, a.File))
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		cancel()
		if err != nil {
			return rep, loaded, fmt.Errorf("docker load %s: %v: %s", a.File, err, strings.TrimSpace(out.String()))
		}
		img, err := CheckImage(ctx, a)
		if err != nil {
			return rep, loaded, err
		}
		loaded = append(loaded, *img)
	}
	if len(loaded) == 0 {
		return rep, nil, errors.New("the release holds no images for this architecture")
	}
	return rep, loaded, nil
}
