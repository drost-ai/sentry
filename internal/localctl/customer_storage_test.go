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
		split        bool
		noWAL        bool
		free         uint64
		filesystems  int
	}{
		{"shared device", "measured", false, false, 150, 1},
		{"split device", "measured", true, false, 150, 2},
		{"unavailable WAL mount", "unknown", false, true, 150, 1},
		{"insufficient aggregate", "insufficient", false, false, 100, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := func(path string) (string, StorageFilesystem, error) {
				device := "8:1"
				switch path {
				case "/data/db/pg17", "/data/archive", "/data/platform/backups", "/data/spool", "/data/docker", "/data/containerd":
				case "/data/wal/live":
					if tc.noWAL {
						return "", StorageFilesystem{}, errors.New("missing WAL path")
					}
					if tc.split {
						device = "8:2"
					}
				default:
					t.Fatalf("incorrect storage path %s", path)
				}
				return path, StorageFilesystem{Device: device, TotalBytes: 200, AvailableBytes: tc.free}, nil
			}
			report, err := customerStorageInventory(t.Context(), p, StorageInventoryOptions{
				ContainerdRoot: "/data/containerd",
				RequiredBytes:  map[string]uint64{"postgresql_data": 80, "postgresql_wal": 60},
			}, run, probe)
			if err != nil {
				t.Fatal(err)
			}
			if report.Status != tc.status || len(report.Filesystems) != tc.filesystems || len(report.Paths) != 7 {
				t.Fatalf("unexpected report: %+v", report)
			}
			if !tc.split && !tc.noWAL && (report.Filesystems[0].RequiredBytes != 140 || len(report.Filesystems[0].Roles) != 7) {
				t.Fatalf("shared device counted incorrectly: %+v", report.Filesystems[0])
			}
		})
	}
}
