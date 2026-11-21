package localctl

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgprofile"
	sizing "github.com/drost-ai/sentry/internal/platform/sizing/contract"
	"github.com/drost-ai/sentry/internal/refprofile"
)

const CapturePlanFormat = "drost.sentry.inactive-capture-plan.v3"

type CapturePlanningOptions struct {
	ContainerdRoot         string
	BackupDir              string
	RequiredBytes          map[string]uint64
	PhysicalAllocation     *sizing.PhysicalAllocation
	MinimumDeviceFreeBytes uint64
}

type CapturePlan struct {
	Format                 string                     `json:"format"`
	Installation           string                     `json:"installation"`
	ObservingPlanSHA256    string                     `json:"observing_plan_sha256"`
	ProfileSHA256          string                     `json:"profile_sha256"`
	ReleaseManifestSHA256  string                     `json:"release_manifest_sha256"`
	RuntimeSHA256          string                     `json:"runtime_manifest_sha256"`
	EdgeSHA256             string                     `json:"edge_manifest_sha256"`
	ConfigSHA256           map[string]string          `json:"active_config_sha256"`
	Images                 []captureImage             `json:"images"`
	Postgres               capturePostgresPlan        `json:"postgres_startup"`
	BackupSourceScan       string                     `json:"backup_source_scan,omitempty"`
	Targets                []captureTarget            `json:"targets"`
	PhysicalAllocation     *sizing.PhysicalAllocation `json:"physical_allocation,omitempty"`
	Slice                  string                     `json:"slice"`
	UID                    int                        `json:"installer_uid"`
	GID                    int                        `json:"installer_gid"`
	MinimumDeviceFreeBytes uint64                     `json:"minimum_device_free_bytes"`
	Digest                 string                     `json:"digest"`
}

type captureTarget struct {
	Role          string `json:"role"`
	Service       string `json:"service,omitempty"`
	Path          string `json:"host_path,omitempty"`
	Volume        string `json:"volume,omitempty"`
	ContainerPath string `json:"container_path,omitempty"`
	RequiredBytes uint64 `json:"required_bytes"`
	Writable      bool   `json:"writable"`
}

type captureImage struct {
	Service        string   `json:"service"`
	Reference      string   `json:"reference"`
	ConfigDigest   string   `json:"config_digest"`
	ManifestDigest string   `json:"manifest_digest"`
	DiffIDs        []string `json:"diff_ids,omitempty"`
}

type capturePostgresPlan struct {
	Command     []string               `json:"command"`
	Environment map[string]string      `json:"environment"`
	Mounts      []capturePostgresMount `json:"mounts"`
}

type capturePostgresMount struct {
	Type        string `json:"type"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	RW          bool   `json:"read_write"`
}

func (c CapturePlan) digest() string {
	c.Digest = ""
	return sha256Hex(renderJSON(c))
}

// BuildCapturePlan renders the inactive target without running Compose or
// initializing its storage. Required bytes are reviewed planning inputs,
// never a sizing verdict or authorization to start capture.
func BuildCapturePlan(p *Profile, observing *Plan, opts CapturePlanningOptions) (*CapturePlan, error) {
	if !p.observing() || p.ReferenceProfile != refprofile.Name || p.Gateway.CaptureFailurePolicy != contract.CaptureAvailabilityPreferred ||
		!p.composePostgres() || p.postgres().ResourceProfile != pgprofile.CapacityV2 ||
		p.Archive == nil || p.Archive.Adapter != "local" || p.Customer.TLS.HTTP2 || p.Customer.cgroupParent() == "" {
		return nil, errors.New("inactive placement requires the observing HTTP/1.1 case with Compose PostgreSQL capacity-4c8g-v2, local archive, and a resource slice")
	}
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return nil, err
	}
	applied, err := requireCustomerPlan(p, observing, cp)
	if err != nil {
		return nil, err
	}
	if cp.NextObservationStart != 0 || cp.PlanDigest != applied.Digest || (cp.Phase != PhasePrepared && cp.Phase != PhaseCutover) {
		return nil, errors.New("prepare the current reviewed observing plan before reviewing capture placement")
	}
	release, err := p.release()
	if err != nil {
		return nil, err
	}
	if release.Arch != "amd64" {
		return nil, errors.New("inactive capture placement covers only the first native amd64 case")
	}
	pg, pgPlatform, err := p.dependencyImage("postgresql")
	if err != nil {
		return nil, err
	}

	// This copy is only used to render and hash prospective files. It
	// never flows into apply or any runtime lifecycle command.
	active := *p
	active.activation = ActivationActive
	runtime, err := renderCustomerRuntime(&active)
	if err != nil {
		return nil, err
	}
	edge, err := renderCustomerEdge(&active, cp.CutoverDone)
	if err != nil {
		return nil, err
	}
	l := p.Layout()
	if !filepath.IsAbs(opts.ContainerdRoot) || opts.MinimumDeviceFreeBytes == 0 {
		return nil, errors.New("review an absolute containerd root and nonzero minimum free bytes per device")
	}
	backup := opts.BackupDir
	if backup == "" {
		backup = filepath.Join(l.PlatformState, "backups")
	}
	if !filepath.IsAbs(backup) {
		return nil, errors.New("backup directory must be absolute")
	}
	dataVolume, socketVolume := p.composeProject()+"_"+composePGData, p.composeProject()+"_"+composePGSocket
	targets := []captureTarget{
		{Role: "docker"},
		{Role: "containerd", Path: opts.ContainerdRoot},
		{Role: "postgresql_data", Service: "postgres", Volume: dataVolume, ContainerPath: "/var/lib/postgresql/data", Writable: true},
		{Role: "postgresql_wal", Service: "postgres", Volume: dataVolume, ContainerPath: "/var/lib/postgresql/data/pg_wal", Writable: true},
		{Role: "postgresql_socket", Service: "postgres", Volume: socketVolume, ContainerPath: "/var/run/postgresql", Writable: true},
		{Role: "spool", Service: "gateway", Path: l.GatewayState, ContainerPath: "/state/gateway-state", Writable: true},
		{Role: "platform_state", Service: "platform", Path: l.PlatformState, ContainerPath: "/state/platform-state", Writable: true},
		{Role: "evidence_blobs", Service: "platform", Path: filepath.Join(l.PlatformState, "blobs"), ContainerPath: "/state/platform-state/blobs", Writable: true},
		{Role: "evidence_staging", Service: "platform", Path: filepath.Join(l.PlatformState, "blobs", "staging"), ContainerPath: "/state/platform-state/blobs/staging", Writable: true},
		{Role: "archive", Service: "platform", Path: filepath.Join(l.Root, "platform-archive"), ContainerPath: "/state/platform-archive", Writable: true},
		{Role: "archive_staging", Service: "platform", Path: filepath.Join(l.PlatformState, "archive-staging"), ContainerPath: "/state/platform-state/archive-staging", Writable: true},
		{Role: "backup", Path: backup, Writable: true},
		{Role: "frontdoor_state", Service: "frontdoor", Path: l.edgeState(), ContainerPath: "/edge/state", Writable: true},
	}
	if p.Archive.PreservationKeys != nil {
		targets = append(targets, captureTarget{Role: "preservation_staging", Service: "platform", Path: filepath.Join(l.PlatformState, "preservation-staging"), ContainerPath: "/state/platform-state/preservation-staging", Writable: true})
	}
	allocation, err := validateCaptureAllocations(targets, opts.RequiredBytes, opts.PhysicalAllocation)
	if err != nil {
		return nil, err
	}
	for i := range targets {
		targets[i].RequiredBytes = opts.RequiredBytes[targets[i].Role]
	}
	if err := validateRenderedCaptureTargets(p.composeProject(), runtime, edge, targets); err != nil {
		return nil, err
	}
	postgresPlan, err := plannedCapturePostgres(p.composeProject(), runtime)
	if err != nil {
		return nil, err
	}
	plan := &CapturePlan{
		Format: CapturePlanFormat, Installation: p.Installation, ObservingPlanSHA256: applied.Digest,
		ProfileSHA256: p.Digest(), ReleaseManifestSHA256: release.Verified.Digest,
		RuntimeSHA256: sha256Hex(runtime), EdgeSHA256: sha256Hex(edge),
		ConfigSHA256: map[string]string{
			"gateway":     sha256Hex(renderJSON(active.GatewayConfig())),
			"platform":    sha256Hex(renderJSON(active.PlatformConfig())),
			"frontdoor":   sha256Hex(renderJSON(active.frontDoorConfig())),
			"restoration": sha256Hex(renderJSON(active.restorationConfig())),
		},
		Images: []captureImage{
			{"runtime", release.Runtime.Image.Reference, release.Runtime.Image.ConfigDigest, release.Runtime.Image.ManifestDigest, release.Runtime.Image.DiffIDs},
			{"edge", release.Edge.Image.Reference, release.Edge.Image.ConfigDigest, release.Edge.Image.ManifestDigest, release.Edge.Image.DiffIDs},
			{"postgres", pg.LocalReference(pgPlatform), pgPlatform.ConfigDigest, pgPlatform.ManifestDigest, nil},
		},
		Postgres: postgresPlan, BackupSourceScan: p.postgres().BackupSourceScan,
		PhysicalAllocation: allocation,
		Targets:            targets, Slice: p.Customer.cgroupParent(), UID: os.Getuid(), GID: os.Getgid(),
		MinimumDeviceFreeBytes: opts.MinimumDeviceFreeBytes,
	}
	plan.Digest = plan.digest()
	return plan, nil
}

// Validate each intended writable path against the actual rendered
// capture manifest, including nested paths under the most specific bind.
func validateRenderedCaptureTargets(project string, runtime, edge []byte, targets []captureTarget) error {
	var runtimeDoc, edgeDoc composeManifest
	if json.Unmarshal(runtime, &runtimeDoc) != nil || json.Unmarshal(edge, &edgeDoc) != nil {
		return errors.New("invalid rendered capture manifests")
	}
	for _, target := range targets {
		if target.Service == "" {
			continue
		}
		service := runtimeDoc.Services[target.Service]
		if target.Service == "frontdoor" {
			service = edgeDoc.Services[target.Service]
		}
		var source, dest, mode string
		for _, mount := range service.Volumes {
			parts := strings.Split(mount, ":")
			if len(parts) < 2 || len(parts) > 3 {
				return errors.New("capture mounts must use the reviewed simple Compose layout")
			}
			mountDest := filepath.Clean(parts[1])
			if len(mountDest) <= len(dest) || (mountDest != target.ContainerPath &&
				!strings.HasPrefix(target.ContainerPath, mountDest+"/")) {
				continue
			}
			source, dest, mode = strings.ReplaceAll(parts[0], "$$", "$"), mountDest, ""
			if len(parts) == 3 {
				mode = parts[2]
			}
		}
		if dest == "" || (mode != "" && mode != "rw") {
			return fmt.Errorf("capture target %s lacks the intended writable service mount", target.Role)
		}
		if target.Volume != "" {
			if project+"_"+source != target.Volume {
				return fmt.Errorf("capture target %s volume differs from the manifest", target.Role)
			}
		} else if !filepath.IsAbs(source) || filepath.Join(source, strings.TrimPrefix(target.ContainerPath, dest)) != target.Path {
			return fmt.Errorf("capture target %s source differs from the manifest", target.Role)
		}
	}
	return nil
}

func plannedCapturePostgres(project string, runtime []byte) (capturePostgresPlan, error) {
	var doc composeManifest
	if err := json.Unmarshal(runtime, &doc); err != nil {
		return capturePostgresPlan{}, errors.New("invalid rendered PostgreSQL manifest")
	}
	service, ok := doc.Services["postgres"]
	if !ok || len(service.Command) == 0 || service.Command[0] != "postgres" || service.User != "" {
		return capturePostgresPlan{}, errors.New("rendered PostgreSQL entrypoint plan differs")
	}
	plan := capturePostgresPlan{Command: service.Command, Environment: service.Environment}
	for _, spec := range service.Volumes {
		parts := strings.Split(spec, ":")
		if len(parts) < 2 || len(parts) > 3 {
			return capturePostgresPlan{}, errors.New("invalid rendered PostgreSQL mount")
		}
		mount := capturePostgresMount{Type: "bind", Source: strings.ReplaceAll(parts[0], "$$", "$"),
			Destination: parts[1], RW: len(parts) == 2 || parts[2] == "rw"}
		if !filepath.IsAbs(mount.Source) {
			mount.Type, mount.Source = "volume", project+"_"+mount.Source
		}
		plan.Mounts = append(plan.Mounts, mount)
	}
	return plan, nil
}

func readPlacementDocument[T any](path string) (T, error) {
	var doc T
	f, err := os.Open(path)
	if err != nil {
		return doc, err
	}
	defer f.Close()
	return decodePlacementDocument[T](f)
}

func decodePlacementDocument[T any](r io.Reader) (T, error) {
	var doc T
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(raw) > limit {
		return doc, errors.New("unreadable or oversized placement document")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&doc) != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
		return doc, errors.New("invalid placement document")
	}
	return doc, nil
}

func ReadCapturePlan(path string) (CapturePlan, error) {
	plan, err := readPlacementDocument[CapturePlan](path)
	if err != nil {
		return plan, err
	}
	if plan.Format != CapturePlanFormat || plan.Digest != plan.digest() ||
		len(plan.Targets) == 0 || len(plan.Images) != 3 {
		return plan, errors.New("inactive capture plan format or digest differs")
	}
	return plan, nil
}

func validateCapturePlan(p *Profile, observing *Plan, reviewed CapturePlan) (*CapturePlan, error) {
	opts := CapturePlanningOptions{RequiredBytes: captureDirectReserves(reviewed.Targets),
		MinimumDeviceFreeBytes: reviewed.MinimumDeviceFreeBytes, PhysicalAllocation: reviewed.PhysicalAllocation}
	for _, target := range reviewed.Targets {
		switch target.Role {
		case "containerd":
			opts.ContainerdRoot = target.Path
		case "backup":
			opts.BackupDir = target.Path
		}
	}
	actual, err := BuildCapturePlan(p, observing, opts)
	if err != nil {
		return nil, err
	}
	if reviewed.Digest != actual.Digest || !slices.Equal(renderJSON(reviewed), renderJSON(actual)) {
		return nil, errors.New("reviewed inactive capture plan differs from the current observing installation and release")
	}
	return actual, nil
}
