package localctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/discovery"
	"github.com/drost-ai/sentry/internal/pgprofile"
	"github.com/drost-ai/sentry/internal/preview"
	"github.com/drost-ai/sentry/internal/release"
)

const CapturePlacementFormat = "drost.sentry.inactive-capture-placement.v3"

type CapturePlacement struct {
	Format                   string                  `json:"format"`
	Purpose                  string                  `json:"purpose"`
	Binding                  capturePlacementBinding `json:"binding"`
	BindingSHA256            string                  `json:"binding_sha256"`
	Filesystems              []StorageFilesystem     `json:"filesystems"`
	WALDirectoryPresent      bool                    `json:"wal_directory_present"`
	VerifiedStagedPostgresID string                  `json:"verified_staged_postgres_id,omitempty"`
}

type capturePlacementBinding struct {
	PlanSHA256            string                  `json:"capture_plan_sha256"`
	ObservingPlanSHA256   string                  `json:"observing_plan_sha256"`
	ReleaseSHA256         string                  `json:"release_manifest_sha256"`
	DockerDaemon          string                  `json:"docker_daemon"`
	HostTuple             string                  `json:"host_tuple"`
	HostSupportSHA256     string                  `json:"host_support_decision_sha256,omitempty"`
	DockerRoot            string                  `json:"docker_root"`
	StorageDriver         string                  `json:"storage_driver"`
	ImageStore            string                  `json:"image_store"`
	Slice                 captureSlice            `json:"slice"`
	Images                []string                `json:"image_ids"`
	Targets               []captureMeasuredTarget `json:"targets"`
	WALDirectory          *captureMeasuredTarget  `json:"wal_directory,omitempty"`
	PostgresIdentity      captureIdentity         `json:"postgres_identity"`
	PostgresBackupProject string                  `json:"postgres_backup_project,omitempty"`
	SentryIdentity        captureIdentity         `json:"sentry_identity"`
}

type captureSlice struct {
	Path          string `json:"cgroup_path"`
	Inode         uint64 `json:"inode"`
	CPUQuota      uint64 `json:"cpu_quota"`
	CPUPeriod     uint64 `json:"cpu_period"`
	EffectiveCPUs string `json:"effective_cpuset"`
	MemoryMax     uint64 `json:"memory_max"`
	SwapMax       uint64 `json:"swap_max"`
}

type captureMeasuredTarget struct {
	Role    string `json:"role"`
	Path    string `json:"host_path"`
	Volume  string `json:"volume,omitempty"`
	Device  string `json:"device"`
	MountID uint64 `json:"mount_id"`
	Inode   uint64 `json:"source_inode"`
}

type capturePathProbe func(string, bool) (captureMeasuredTarget, StorageFilesystem, error)

type captureVolume struct {
	Name       string
	Driver     string
	Scope      string
	Mountpoint string
	Labels     map[string]string
	Options    map[string]string
}

type captureProbe struct {
	docker               storageCommand
	host                 func(context.Context, []byte) (*discovery.Eligibility, error)
	hostReport           func(context.Context, []byte) (*discovery.Report, error)
	hostSupport          *verifiedCaptureHostSupport
	slice                func(context.Context, string) (captureSlice, error)
	path                 capturePathProbe
	stagedPostgresID     string
	stagedPlatformID     string
	stagedSlicePath      string
	processInSlice       func(int, string) error
	verifyStagedObserver func(context.Context, string) error
}

func defaultCaptureProbe() captureProbe {
	report := func(ctx context.Context, engineInfo []byte) (*discovery.Report, error) {
		return discovery.HostReportWithRunner(ctx, func(ctx context.Context, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "info" {
				return engineInfo, nil
			}
			return localStorageDocker(ctx, args...)
		})
	}
	return captureProbe{docker: localStorageDocker, path: inspectInactiveCapturePath, slice: inspectCaptureSlice,
		processInSlice: verifyCaptureProcessSlice, hostReport: report,
		host: func(ctx context.Context, engineInfo []byte) (*discovery.Eligibility, error) {
			r, err := report(ctx, engineInfo)
			if err != nil {
				return nil, err
			}
			return &r.Eligibility, nil
		}}
}

// CheckCapturePlacement verifies the reviewed inactive target. A recheck
// also establishes continuity with the previous receipt. The access tests
// use disposable containers with a fixed probe entrypoint.
func CheckCapturePlacement(ctx context.Context, p *Profile, observing *Plan, reviewed CapturePlan, prior *CapturePlacement) (*CapturePlacement, error) {
	return CheckCapturePlacementWithHostSupport(ctx, p, observing, reviewed, prior, "")
}

// CheckCapturePlacementWithHostSupport optionally admits a scoped signed
// host decision while retaining the embedded support gate by default.
func CheckCapturePlacementWithHostSupport(ctx context.Context, p *Profile, observing *Plan, reviewed CapturePlan, prior *CapturePlacement, supportPath string) (*CapturePlacement, error) {
	unlock, err := lockProfileOperation(p)
	if err != nil {
		return nil, err
	}
	defer unlock()
	plan, err := validateCapturePlan(p, observing, reviewed)
	if err != nil {
		return nil, err
	}
	checkpoint, err := loadCaptureTransition(p.Layout(), p.Installation)
	if err != nil {
		return nil, err
	}
	staged, err := stagedPostgresForRecheck(*plan, prior, checkpoint)
	if err != nil {
		return nil, err
	}
	approval, err := readCaptureHostSupport(p, supportPath)
	if err != nil {
		return nil, err
	}
	probe := defaultCaptureProbe()
	probe.hostSupport = approval
	probe.stagedPostgresID = staged
	if staged == "" {
		if err := p.verifyObservationProcesses(ctx); err != nil {
			return nil, fmt.Errorf("verify the current observing installation: %w", err)
		}
	} else {
		probe.verifyStagedObserver = p.verifyObservationProcessesExcept
	}
	return checkCapturePlacement(ctx, p.composeProject(), *plan, prior, probe)
}

func stagedPostgresForRecheck(plan CapturePlan, prior *CapturePlacement, checkpoint *captureTransition) (string, error) {
	if checkpoint == nil || checkpoint.Phase == captureRolledBack || checkpoint.StagedPostgresID == "" {
		return "", nil
	}
	if (checkpoint.Phase != captureStageIntent && checkpoint.Phase != captureStaged && checkpoint.Phase != captureSwitchIntent) ||
		prior == nil || prior.BindingSHA256 != checkpoint.BindingSHA256 ||
		checkpoint.Binding.PlanSHA256 != plan.Digest ||
		checkpoint.Binding.ObservingPlanSHA256 != plan.ObservingPlanSHA256 ||
		checkpoint.Binding.ReleaseSHA256 != plan.ReleaseManifestSHA256 {
		return "", errors.New("staged postgres requires the matching reviewed checkpoint and placement receipt")
	}
	return checkpoint.StagedPostgresID, nil
}

const captureContainerdStore = "io.containerd.snapshotter.v1"

type captureEngine struct {
	ID, DockerRootDir, CgroupDriver, CgroupVersion, Driver, Architecture string
	DriverStatus                                                         [][]string
	SecurityOptions                                                      []string
	imageStore                                                           string
}

func readCaptureEngine(ctx context.Context, docker storageCommand) (captureEngine, []byte, error) {
	raw, err := docker(ctx, "info", "--format", "{{json .}}")
	var info captureEngine
	if err != nil || json.Unmarshal(raw, &info) != nil || info.ID == "" || !filepath.IsAbs(info.DockerRootDir) ||
		info.CgroupDriver != "systemd" || info.CgroupVersion != "2" ||
		(info.Architecture != "x86_64" && info.Architecture != "amd64") {
		return info, nil, errors.New("capture target requires a local Linux amd64 Docker daemon with a systemd cgroup v2 driver")
	}
	for _, option := range info.SecurityOptions {
		if strings.Contains(option, "rootless") {
			return info, nil, errors.New("capture target requires rootful Docker")
		}
	}
	contract, err := preview.Load()
	if err != nil {
		return info, nil, err
	}
	platform, ok := contract.Platform("amd64")
	if !ok || !slices.Contains(platform.StorageDrivers, info.Driver) {
		return info, nil, errors.New("capture target has an unsupported Docker storage driver")
	}
	marker := false
	for _, row := range info.DriverStatus {
		if len(row) == 0 || row[0] != "driver-type" {
			continue
		}
		if marker || len(row) != 2 || row[1] != captureContainerdStore {
			return info, nil, errors.New("capture target has an ambiguous Docker image store marker")
		}
		marker = true
	}
	switch {
	case info.Driver == "overlay2" && !marker:
		info.imageStore = "classic"
	case info.Driver == "overlayfs" && marker:
		info.imageStore = captureContainerdStore
	default:
		return info, nil, errors.New("capture target Docker storage driver and image store marker disagree")
	}
	return info, raw, nil
}

func checkCapturePlacement(ctx context.Context, project string, plan CapturePlan, prior *CapturePlacement, probe captureProbe) (*CapturePlacement, error) {
	info, raw, err := readCaptureEngine(ctx, probe.docker)
	if err != nil {
		return nil, err
	}
	proof := &CapturePlacement{Format: CapturePlacementFormat, Purpose: "inactive placement only; no supported fit or capture transition"}
	proof.Binding.HostTuple, proof.Binding.HostSupportSHA256, err = assessCaptureHost(ctx, raw, info, probe)
	if err != nil {
		return nil, err
	}
	return measureCapturePlacement(ctx, project, plan, prior, probe, info, proof)
}

func assessCaptureHost(ctx context.Context, raw []byte, info captureEngine, probe captureProbe) (string, string, error) {
	if probe.hostSupport != nil {
		report, err := probe.hostReport(ctx, raw)
		if err != nil {
			return "", "", err
		}
		return checkCaptureHostDecision(probe.hostSupport, report, info, time.Now().UTC())
	}
	host, err := probe.host(ctx, raw)
	if err != nil || host == nil {
		return "", "", errors.New("capture target lacks an exact customer-qualified host tuple")
	}
	return checkCaptureHostDecision(nil, &discovery.Report{Eligibility: *host}, info, time.Now().UTC())
}

// measureCapturePlacement measures storage and actual service access. The
// installer only calls it after qualification. The synthetic test harness
// uses its own evidence format and has no installer entry point.
func measureCapturePlacement(ctx context.Context, project string, plan CapturePlan, prior *CapturePlacement,
	probe captureProbe, info captureEngine, proof *CapturePlacement) (*CapturePlacement, error) {
	slice, err := probe.slice(ctx, plan.Slice)
	if err != nil {
		return nil, err
	}
	probe.stagedSlicePath = slice.Path
	bound := capturePlacementBinding{PlanSHA256: plan.Digest, ObservingPlanSHA256: plan.ObservingPlanSHA256,
		ReleaseSHA256: plan.ReleaseManifestSHA256, DockerDaemon: info.ID, HostTuple: proof.Binding.HostTuple,
		HostSupportSHA256: proof.Binding.HostSupportSHA256,
		DockerRoot:        info.DockerRootDir, StorageDriver: info.Driver, ImageStore: info.imageStore, Slice: slice}
	var pgImage capturePostgresImage
	for _, im := range plan.Images {
		data, err := probe.docker(ctx, "image", "inspect", "--format", "{{json .}}", im.Reference)
		var actual struct {
			ID, Os, Architecture string
			RootFS               struct{ Layers []string }
			Config               struct {
				Env, Entrypoint []string
				User            string
			}
		}
		pin := release.Image{ConfigDigest: im.ConfigDigest, ManifestDigest: im.ManifestDigest}
		if err != nil || json.Unmarshal(data, &actual) != nil || actual.Os != "linux" || actual.Architecture != "amd64" ||
			!pin.Identifies(actual.ID) ||
			(im.Service != "postgres" && (len(im.DiffIDs) == 0 || !slices.Equal(actual.RootFS.Layers, im.DiffIDs))) {
			return nil, fmt.Errorf("missing or mismatched pinned %s image on the target daemon", im.Service)
		}
		if im.Service == "postgres" {
			if !slices.Contains(actual.Config.Env, "PGDATA=/var/lib/postgresql/data") ||
				len(actual.Config.Entrypoint) != 1 || filepath.Base(actual.Config.Entrypoint[0]) != "docker-entrypoint.sh" ||
				(actual.Config.User != "" && actual.Config.User != "0" && actual.Config.User != "0:0") {
				return nil, errors.New("pinned PostgreSQL image startup identity differs from the capture layout")
			}
			pgImage = capturePostgresImage{id: actual.ID, user: actual.Config.User,
				entrypoint: actual.Config.Entrypoint, environment: actual.Config.Env}
		}
		bound.Images = append(bound.Images, actual.ID)
	}
	if pgImage.id == "" || uint64(plan.UID) > math.MaxUint32 || uint64(plan.GID) > math.MaxUint32 {
		return nil, errors.New("invalid reviewed capture service identity")
	}
	var pgAccess, sentryAccess []captureAccessTarget
	var pgdataVolume string
	volumes := map[string]captureVolume{}
	devices := map[string]*StorageFilesystem{}
	for _, target := range plan.Targets {
		path := target.Path
		if target.Role == "docker" {
			path = info.DockerRootDir
		}
		if target.Volume != "" {
			volume, ok := volumes[target.Volume]
			if !ok {
				volume, err = readCaptureVolume(ctx, probe.docker, project, target.Volume)
				if err != nil {
					return nil, err
				}
				volumes[target.Volume] = volume
			}
			path = volume.Mountpoint
		}
		measured, fs, err := probe.path(path, target.Writable)
		if err != nil {
			return nil, fmt.Errorf("capture placement %s: %w", target.Role, err)
		}
		// The reviewed first case has WAL under the same PostgreSQL
		// mount. An empty pre-provisioned volume may not have pg_wal yet.
		// Bind the parent either way and check the child if it exists.
		if target.Role == "postgresql_wal" {
			wal, _, err := probe.path(filepath.Join(path, "pg_wal"), true)
			if err == nil {
				if wal.Device != measured.Device || wal.MountID != measured.MountID {
					return nil, errors.New("PostgreSQL WAL is outside its reviewed data mount")
				}
				wal.Role, wal.Volume = target.Role, target.Volume
				bound.WALDirectory = &wal
				proof.WALDirectoryPresent = true
				pgAccess = append(pgAccess, captureAccessTarget{source: target.Volume, volume: true, subdir: "/pg_wal"})
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("capture placement PostgreSQL WAL: %w", err)
			}
		}
		if target.Writable && target.Role != "postgresql_wal" {
			if target.Service == "postgres" {
				pgAccess = append(pgAccess, captureAccessTarget{source: target.Volume, volume: true})
			} else {
				sentryAccess = append(sentryAccess, captureAccessTarget{source: path})
			}
		}
		if target.Role == "postgresql_data" {
			pgdataVolume = target.Volume
		}
		measured.Role, measured.Volume = target.Role, target.Volume
		bound.Targets = append(bound.Targets, measured)
		row := devices[fs.Device]
		if row == nil {
			row = &fs
			devices[fs.Device] = row
		}
		row.AvailableBytes = min(row.AvailableBytes, fs.AvailableBytes)
		row.TotalBytes = min(row.TotalBytes, fs.TotalBytes)
		row.Roles = append(row.Roles, target.Role)
		if err := addCaptureReserve(row, target.RequiredBytes); err != nil {
			return nil, err
		}
	}
	if err := applyCaptureSharedReserves(plan, bound.Targets, devices); err != nil {
		return nil, err
	}
	var blobs, staging captureMeasuredTarget
	for _, target := range bound.Targets {
		switch target.Role {
		case "evidence_blobs":
			blobs = target
		case "evidence_staging":
			staging = target
		}
	}
	if blobs.MountID == 0 || blobs.MountID != staging.MountID || blobs.Device != staging.Device {
		return nil, errors.New("capture blob and staging paths need the same backing mount")
	}
	for _, device := range devices {
		if device.AvailableBytes < device.RequiredBytes ||
			device.AvailableBytes-device.RequiredBytes < plan.MinimumDeviceFreeBytes {
			return nil, fmt.Errorf("capture device %s lacks the reviewed allocation and remaining headroom", device.Device)
		}
		slices.Sort(device.Roles)
		proof.Filesystems = append(proof.Filesystems, *device)
	}
	slices.SortFunc(proof.Filesystems, func(a, b StorageFilesystem) int { return strings.Compare(a.Device, b.Device) })
	pgImage.identity, err = probePostgresIdentity(ctx, probe.docker, pgImage.id)
	if err != nil {
		return nil, err
	}
	bound.PostgresIdentity = pgImage.identity
	bound.SentryIdentity = captureIdentity{UID: uint32(plan.UID), GID: uint32(plan.GID)}
	staged, err := checkCaptureVolumeUsers(ctx, probe, project, plan, pgImage, volumes)
	if err != nil {
		return nil, err
	}
	if plan.BackupSourceScan == pgprofile.MaterializedBackupV1 {
		if pgdataVolume == "" {
			return nil, errors.New("materialized backup requires the reviewed PostgreSQL data volume")
		}
		bound.PostgresBackupProject, err = probeCaptureBackupProject(ctx, probe.docker, pgImage, pgdataVolume)
		if err != nil {
			return nil, err
		}
	}
	proof.Binding, proof.BindingSHA256 = bound, sha256Hex(renderJSON(bound))
	if err := verifyCapturePlacementRecheck(prior, proof); err != nil {
		return nil, err
	}
	if staged != "" && probe.verifyStagedObserver != nil {
		if err := probe.verifyStagedObserver(ctx, staged); err != nil {
			return nil, fmt.Errorf("verify the observing installation beside staged postgres: %w", err)
		}
	}
	if err := probeCaptureIdentityAccess(ctx, probe.docker, pgImage.id, bound.PostgresIdentity, pgAccess); err != nil {
		return nil, err
	}
	if err := probeCaptureIdentityAccess(ctx, probe.docker, pgImage.id, bound.SentryIdentity, sentryAccess); err != nil {
		return nil, err
	}
	proof.VerifiedStagedPostgresID, err = checkCaptureVolumeUsers(ctx, probe, project, plan, pgImage, volumes)
	if err != nil {
		return nil, err
	}
	return proof, nil
}

func verifyCapturePlacementRecheck(prior, current *CapturePlacement) error {
	if prior == nil {
		return nil
	}
	if prior.Format != current.Format || prior.BindingSHA256 != sha256Hex(renderJSON(prior.Binding)) ||
		prior.WALDirectoryPresent != (prior.Binding.WALDirectory != nil) {
		return errors.New("invalid prior capture placement receipt; repeat preflight")
	}
	old, now := prior.Binding, current.Binding
	if old.WALDirectory != nil {
		if now.WALDirectory == nil {
			return errors.New("previously verified PostgreSQL WAL directory disappeared")
		}
		if *old.WALDirectory != *now.WALDirectory {
			return errors.New("previously verified PostgreSQL WAL directory was replaced")
		}
	}
	// The verifier already checked the new WAL child is on the reviewed
	// data mount. The receipt now binds it for all subsequent rechecks.
	old.WALDirectory, now.WALDirectory = nil, nil
	if !bytes.Equal(renderJSON(old), renderJSON(now)) {
		return errors.New("capture placement identity changed since preflight; review the actual target again")
	}
	return nil
}

func readCaptureVolume(ctx context.Context, docker storageCommand, project, name string) (captureVolume, error) {
	var volume captureVolume
	raw, err := docker(ctx, "volume", "inspect", "--format", "{{json .}}", name)
	if err != nil || json.Unmarshal(raw, &volume) != nil || volume.Name != name ||
		volume.Driver != "local" || volume.Scope != "local" || len(volume.Options) != 0 || !filepath.IsAbs(volume.Mountpoint) ||
		volume.Labels["com.docker.compose.project"] != project ||
		volume.Labels["com.docker.compose.volume"] != strings.TrimPrefix(name, project+"_") {
		return volume, fmt.Errorf("provide the owned plain-local Compose volume %s", name)
	}
	return volume, nil
}

func captureControlGroup(ctx context.Context, unit string) (string, error) {
	out, err := exec.CommandContext(ctx, "systemctl", "show", unit, "--property=ControlGroup", "--value").Output()
	if err != nil {
		return "", errors.New("read actual systemd resource slice")
	}
	path := strings.TrimSpace(string(out))
	return path, nil
}

func ReadCapturePlacement(path string) (CapturePlacement, error) {
	return readPlacementDocument[CapturePlacement](path)
}
