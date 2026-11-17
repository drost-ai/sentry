package localctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// StorageInventory is a point-in-time host observation for customer sizing.
// The current installation and any supplied requirement are tied to the report.
type StorageInventory struct {
	Format       string              `json:"format"`
	At           time.Time           `json:"at"`
	Installation string              `json:"installation"`
	DockerDaemon string              `json:"docker_daemon,omitempty"`
	Status       string              `json:"status"`
	Paths        []StoragePath       `json:"paths"`
	Filesystems  []StorageFilesystem `json:"filesystems"`
}

type StoragePath struct {
	Role          string `json:"role"`
	Path          string `json:"path,omitempty"`
	Device        string `json:"device,omitempty"`
	Status        string `json:"status"`
	Detail        string `json:"detail,omitempty"`
	RequiredBytes uint64 `json:"required_bytes,omitempty"`
}

type StorageFilesystem struct {
	Device         string   `json:"device"`
	Roles          []string `json:"roles"`
	TotalBytes     uint64   `json:"total_bytes"`
	AvailableBytes uint64   `json:"available_bytes"`
	RequiredBytes  uint64   `json:"required_bytes"`
}

type StorageInventoryOptions struct {
	ContainerdRoot string
	BackupDir      string
	RequiredBytes  map[string]uint64
}

type storageMount struct {
	Source      string
	Destination string
}

// storageHostPath translates a resolved container path through its most
// specific Docker mount. A path on the container overlay has no measured
// host location here.
func storageHostPath(containerPath string, mounts []storageMount) string {
	p := path.Clean(containerPath)
	if !path.IsAbs(p) {
		return ""
	}
	var match storageMount
	for _, mount := range mounts {
		dst := path.Clean(mount.Destination)
		inside := p == dst || strings.HasPrefix(p, strings.TrimSuffix(dst, "/")+"/")
		if inside && filepath.IsAbs(mount.Source) && len(dst) > len(match.Destination) {
			match = storageMount{Source: mount.Source, Destination: dst}
		}
	}
	if match.Destination == "" {
		return ""
	}
	return filepath.Join(match.Source, strings.TrimPrefix(p, match.Destination))
}

type storageCommand func(context.Context, ...string) ([]byte, error)

func localStorageDocker(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, "docker", append([]string{"--host", "unix:///var/run/docker.sock"}, args...)...).Output()
}

// CustomerStorageInventory reads the installed profile on its local Docker
// host. Operators supply paths for externally placed backups and containerd
// when the live daemon's effective root is known.
func CustomerStorageInventory(ctx context.Context, p *Profile, o StorageInventoryOptions) (*StorageInventory, error) {
	return customerStorageInventory(ctx, p, o, localStorageDocker, measureStorageFilesystem)
}

type storageProbe func(string) (string, StorageFilesystem, error)

func customerStorageInventory(ctx context.Context, p *Profile, o StorageInventoryOptions, run storageCommand, probe storageProbe) (*StorageInventory, error) {
	if !p.customer() {
		return nil, errors.New("storage inventory requires a customer Compose profile")
	}
	report := &StorageInventory{Format: "drost.sentry.storage-inventory.v1", At: time.Now().UTC(), Installation: p.Installation,
		Paths: []StoragePath{}, Filesystems: []StorageFilesystem{}}
	paths := []StoragePath{
		{Role: "docker"},
		{Role: "containerd", Path: o.ContainerdRoot, Detail: "provide the running containerd daemon's effective root"},
		{Role: "postgresql_data"},
		{Role: "postgresql_wal"},
		{Role: "spool"},
		{Role: "archive", Status: "not_applicable"},
		{Role: "backup", Path: o.BackupDir},
	}
	docker, containerd, data, wal, spool, archive, backup := &paths[0], &paths[1], &paths[2], &paths[3], &paths[4], &paths[5], &paths[6]
	if p.Archive != nil {
		if p.Archive.Adapter == "local" {
			archive.Status = ""
		} else {
			archive.Status, archive.Detail = "external", "archive capacity belongs to the configured provider"
		}
	}
	if out, err := run(ctx, "info", "--format", "{{json .}}"); err == nil {
		var info struct {
			ID            string
			DockerRootDir string
			DriverStatus  [][]string
		}
		if json.Unmarshal(out, &info) == nil && info.ID != "" {
			docker.Path, report.DockerDaemon = info.DockerRootDir, info.ID
			for _, status := range info.DriverStatus {
				if len(status) == 2 && status[0] == "driver-type" && status[1] == "io.containerd.snapshotter.v1" {
					containerd.Detail = "containerd image store enabled; provide the running containerd daemon's effective root"
				}
			}
		}
	}
	if docker.Path == "" {
		docker.Detail = "local Docker daemon data root could not be determined"
		// The profile may belong to another machine. Never attribute the
		// remaining paths to a verified installation without a local daemon.
		for i := range paths {
			if paths[i].Status == "" {
				paths[i].Status = "unknown"
			}
		}
	} else {
		if p.composePostgres() {
			data.Path, wal.Path, data.Detail = livePostgresStorage(ctx, p, run)
			wal.Detail = data.Detail
		} else if p.postgres() != nil {
			data.Status, wal.Status = "external", "external"
		} else {
			data.Status, wal.Status = "not_applicable", "not_applicable"
		}
		_, gatewayMounts, gatewayErr := liveStorageMounts(ctx, p, run, "gateway")
		spool.Path = storageHostPath("/state/gateway-state", gatewayMounts)
		if spool.Path == "" {
			spool.Detail = "could not confirm the live gateway spool mount"
		}
		_, platformMounts, platformErr := liveStorageMounts(ctx, p, run, "platform")
		if archive.Status == "" {
			archive.Path = storageHostPath("/state/platform-archive", platformMounts)
			if archive.Path == "" {
				archive.Detail = "could not confirm the live local archive mount"
			}
		}
		if backup.Path == "" {
			backup.Path = storageHostPath("/state/platform-state/backups", platformMounts)
			if backup.Path == "" {
				backup.Detail = "could not confirm the live platform backup mount"
			}
		}
		if gatewayErr != nil {
			spool.Detail = gatewayErr.Error()
		}
		if platformErr != nil && archive.Status == "" {
			archive.Detail = platformErr.Error()
		}
	}

	remaining := make(map[string]bool, len(o.RequiredBytes))
	for role := range o.RequiredBytes {
		remaining[role] = true
	}
	devices := map[string]*StorageFilesystem{}
	unknown := false
	for _, storage := range paths {
		storage.RequiredBytes = o.RequiredBytes[storage.Role]
		delete(remaining, storage.Role)
		if storage.Status == "" {
			if storage.Path != "" {
				resolved, fs, err := probe(storage.Path)
				if err == nil {
					storage.Status, storage.Device, storage.Path, storage.Detail = "measured", fs.Device, resolved, ""
					device := devices[fs.Device]
					if device == nil {
						device = &fs
						devices[fs.Device] = device
					}
					device.Roles = append(device.Roles, storage.Role)
					device.AvailableBytes = min(device.AvailableBytes, fs.AvailableBytes)
					device.TotalBytes = min(device.TotalBytes, fs.TotalBytes)
					if storage.RequiredBytes > math.MaxUint64-device.RequiredBytes {
						return nil, errors.New("storage requirements overflow on shared filesystem")
					}
					device.RequiredBytes += storage.RequiredBytes
				} else {
					storage.Detail = err.Error()
				}
			}
			if storage.Status == "" {
				storage.Status = "unknown"
			}
		}
		unknown = unknown || storage.Status == "unknown" || storage.RequiredBytes > 0 && storage.Status != "measured"
		report.Paths = append(report.Paths, storage)
	}
	if len(remaining) > 0 {
		return nil, fmt.Errorf("unrecognized storage requirement roles: %v", remaining)
	}
	report.Status = "measured"
	for _, device := range devices {
		report.Filesystems = append(report.Filesystems, *device)
		if device.RequiredBytes > device.AvailableBytes {
			report.Status = "insufficient"
		}
	}
	if unknown && report.Status != "insufficient" {
		report.Status = "unknown"
	}
	sort.Slice(report.Filesystems, func(i, j int) bool { return report.Filesystems[i].Device < report.Filesystems[j].Device })
	return report, nil
}

func liveStorageMounts(ctx context.Context, p *Profile, run storageCommand, service string) (string, []storageMount, error) {
	out, err := run(ctx, "ps", "-q", "--no-trunc", "--filter", "label=com.docker.compose.service="+service,
		"--filter", "label=com.docker.compose.project="+p.composeProject(),
		"--filter", "label=ai.drost.sentry.installation="+p.Installation)
	ids := strings.Fields(string(out))
	if err != nil || len(ids) != 1 || len(ids[0]) != 64 {
		return "", nil, fmt.Errorf("one live Compose %s service is required", service)
	}
	var mounts []storageMount
	out, err = run(ctx, "inspect", "--type", "container", "--format", "{{json .Mounts}}", ids[0])
	if err != nil || json.Unmarshal(out, &mounts) != nil {
		return "", nil, fmt.Errorf("could not read the %s service mounts", service)
	}
	return ids[0], mounts, nil
}

func livePostgresStorage(ctx context.Context, p *Profile, run storageCommand) (data, wal, detail string) {
	id, mounts, err := liveStorageMounts(ctx, p, run, "postgres")
	if err != nil {
		return "", "", err.Error()
	}
	out, err := run(ctx, "exec", id, "sh", "-eu", "-c",
		`test -d "$PGDATA/pg_wal"; readlink -f -- "$PGDATA"; readlink -f -- "$PGDATA/pg_wal"`)
	location := strings.Split(strings.TrimSpace(string(out)), "\n")
	if err != nil || len(location) != 2 {
		return "", "", "PostgreSQL data and WAL paths could not be resolved"
	}
	data, wal = storageHostPath(location[0], mounts), storageHostPath(location[1], mounts)
	if data == "" || wal == "" {
		detail = "PostgreSQL data or WAL is outside the inspected mounts"
	}
	return data, wal, detail
}
