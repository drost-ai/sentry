package localctl

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestCustomerStorageInventoryMeasuresFilesystems(t *testing.T) {
	p, err := referenceCustomerProfile(t, func(m map[string]any) {
		m["archive"] = map[string]any{"adapter": "local", "keys": map[string]any{"provider": "local"}}
	})
	if err != nil {
		t.Fatal(err)
	}
	postgres := strings.Repeat("a", 64)
	gateway := strings.Repeat("b", 64)
	platform := strings.Repeat("c", 64)
	run := func(_ context.Context, args ...string) ([]byte, error) {
		switch args[0] {
		case "info":
			return []byte(`{"ID":"local-daemon","DockerRootDir":"/data/docker","DriverStatus":[["driver-type","io.containerd.snapshotter.v1"]]}`), nil
		case "ps":
			switch args[4] {
			case "label=com.docker.compose.service=postgres":
				return []byte(postgres), nil
			case "label=com.docker.compose.service=gateway":
				return []byte(gateway), nil
			case "label=com.docker.compose.service=platform":
				return []byte(platform), nil
			}
		case "inspect":
			switch args[len(args)-1] {
			case postgres:
				return []byte(`[{"Source":"/data/db","Destination":"/var/lib/postgresql/data"},
					{"Source":"/data/wal","Destination":"/wal"}]`), nil
			case gateway:
				return []byte(`[{"Source":"/data/spool","Destination":"/state/gateway-state"}]`), nil
			case platform:
				return []byte(`[{"Source":"/data/archive","Destination":"/state/platform-archive"},
					{"Source":"/data/platform","Destination":"/state/platform-state"}]`), nil
			}
		case "exec":
			if args[1] == postgres && strings.Contains(args[len(args)-1], "pg_wal") {
				return []byte("/var/lib/postgresql/data/pg17\n/wal/live\n"), nil
			}
		}
		t.Fatalf("unexpected Docker command: %v", args)
		return nil, nil
	}
	for _, tc := range []struct {
		name, status string
		splitWAL     bool
		noWAL        bool
		splitState   bool
		blobMounts   bool
		splitStage   bool
		stageMount   bool
		free         uint64
		filesystems  int
	}{
		{name: "shared device", status: "measured", free: 300, filesystems: 1},
		{name: "split WAL", status: "measured", splitWAL: true, free: 300, filesystems: 2},
		{name: "unavailable WAL mount", status: "unknown", noWAL: true, free: 300, filesystems: 1},
		{name: "insufficient aggregate", status: "insufficient", free: 200, filesystems: 1},
		{name: "separate platform state alone insufficient", status: "insufficient", splitState: true, free: 300, filesystems: 3},
		{name: "nested blob mount", status: "measured", blobMounts: true, free: 300, filesystems: 2},
		{name: "cross-device blob staging", status: "unsupported_layout", blobMounts: true, splitStage: true, free: 300, filesystems: 3},
		{name: "separate staging bind on same device", status: "unsupported_layout", blobMounts: true, stageMount: true, free: 300, filesystems: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inspect := func(ctx context.Context, args ...string) ([]byte, error) {
				if tc.blobMounts && args[0] == "inspect" && args[len(args)-1] == platform {
					mounts := `[{"Source":"/data/archive","Destination":"/state/platform-archive"},
						{"Source":"/data/platform","Destination":"/state/platform-state"},
						{"Source":"/data/blobs","Destination":"/state/platform-state/blobs"}`
					if tc.stageMount {
						mounts += `,{"Source":"/data/blob-stage","Destination":"/state/platform-state/blobs/staging"}`
					}
					return []byte(mounts + "]"), nil
				}
				return run(ctx, args...)
			}
			probe := func(path string) (string, StorageFilesystem, error) {
				device, available := "8:1", tc.free
				switch path {
				case "/data/db/pg17", "/data/archive", "/data/platform/backups", "/data/spool", "/data/docker", "/data/containerd":
				case "/data/platform", "/data/platform/blobs", "/data/platform/blobs/staging", "/data/platform/archive-staging":
					if tc.splitState {
						device, available = "8:3", 75
					}
				case "/data/offsite-backup":
					device = "8:4"
				case "/data/blobs":
					device = "8:5"
				case "/data/blob-stage", "/data/blobs/staging":
					device = "8:5"
					if tc.splitStage {
						device = "8:6"
					}
				case "/data/wal/live":
					if tc.noWAL {
						return "", StorageFilesystem{}, errors.New("missing WAL path")
					}
					if tc.splitWAL {
						device = "8:2"
					}
				default:
					t.Fatalf("incorrect storage path %s", path)
				}
				return path, StorageFilesystem{Device: device, TotalBytes: 400, AvailableBytes: available}, nil
			}
			opts := StorageInventoryOptions{ContainerdRoot: "/data/containerd",
				RequiredBytes: map[string]uint64{"postgresql_data": 80, "postgresql_wal": 60,
					"platform_state": 60, "evidence_blobs": 30, "evidence_staging": 20}}
			if tc.splitState {
				opts.BackupDir = "/data/offsite-backup"
			}
			report, err := customerStorageInventory(t.Context(), p, opts, inspect, probe)
			if err != nil {
				t.Fatal(err)
			}
			if report.Status != tc.status || len(report.Filesystems) != tc.filesystems || len(report.Paths) != 12 {
				t.Fatalf("unexpected report: %+v", report)
			}
			if tc.name == "shared device" && (report.Filesystems[0].RequiredBytes != 250 || len(report.Filesystems[0].Roles) != 11) {
				t.Fatalf("shared device counted incorrectly: %+v", report.Filesystems[0])
			}
			if tc.splitState {
				for _, fs := range report.Filesystems {
					if (fs.RequiredBytes > fs.AvailableBytes) != (fs.Device == "8:3") {
						t.Fatalf("incorrect insufficient device: %+v", fs)
					}
				}
			}
			if tc.blobMounts {
				paths := map[string]StoragePath{}
				for _, role := range report.Paths {
					paths[role.Role] = role
				}
				wantStage := "/data/blobs/staging"
				if tc.stageMount {
					wantStage = "/data/blob-stage"
				}
				if paths["platform_state"].Path != "/data/platform" ||
					paths["evidence_blobs"].Path != "/data/blobs" ||
					paths["evidence_staging"].Path != wantStage {
					t.Fatalf("nested mounts were not resolved: %+v", paths)
				}
			}
		})
	}
}
