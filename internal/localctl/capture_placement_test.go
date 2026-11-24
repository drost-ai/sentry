package localctl

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/discovery"
	"github.com/drost-ai/sentry/internal/pgprofile"
	"github.com/drost-ai/sentry/internal/preview"
)

func preparedCaptureFixture(t *testing.T) (*Profile, *Plan, CapturePlanningOptions) {
	t.Helper()
	return preparedCaptureBackupFixture(t, "")
}

func preparedCaptureBackupFixture(t *testing.T, backupSourceScan string) (*Profile, *Plan, CapturePlanningOptions) {
	t.Helper()
	path := writeCustomerProfileFixture(t, false, func(m map[string]any) {
		m["catalog"] = map[string]any{"backend": "postgresql", "postgresql": map[string]any{"schema": "sentry", "runtime_role": "sentry_runtime"}}
		m["archive"] = map[string]any{"adapter": "local", "keys": map[string]any{"provider": "local"}}
		merge(m, referenceFragment(t))
		if backupSourceScan != "" {
			m["catalog"].(map[string]any)["postgresql"].(map[string]any)["backup_source_scan"] = backupSourceScan
		}
		m["tls"].(map[string]any)["http2"] = false
		m["resources"] = map[string]any{"cgroup_parent": "sentry-first.slice"}
	})
	EngineArch = func() (string, error) { return "amd64", nil }
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	original, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	active, err := applyProfile(p, original, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	cp := Checkpoints{Format: CheckpointsFormat, Installation: p.Installation, Activation: ActivationObserving,
		ObservationStart: p.observationStart, Phase: PhasePrepared, PlanDigest: active.Digest, ReviewedDigest: original.Digest}
	if err := cp.save(p); err != nil {
		t.Fatal(err)
	}
	opts := CapturePlanningOptions{ContainerdRoot: "/containerd", BackupDir: "/backup",
		RequiredBytes: map[string]uint64{}, MinimumDeviceFreeBytes: 30}
	for _, role := range []string{"docker", "containerd", "postgresql_data", "postgresql_wal", "postgresql_socket", "spool", "platform_state",
		"evidence_blobs", "evidence_staging", "archive", "archive_staging", "backup", "frontdoor_state"} {
		opts.RequiredBytes[role] = 10
	}
	return p, original, opts
}

func TestInactiveCapturePlanBindsReviewedObservationAndDoesNotStage(t *testing.T) {
	p, observing, opts := preparedCaptureFixture(t)
	before, err := os.ReadFile(p.Layout().checkpointsFile())
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildCapturePlan(p, observing, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !p.observing() || plan.ObservingPlanSHA256 == "" || plan.ReleaseManifestSHA256 == "" ||
		plan.RuntimeSHA256 == "" || plan.EdgeSHA256 == "" || plan.ConfigSHA256["platform"] == "" ||
		plan.Digest != plan.digest() || len(plan.Targets) != 13 {
		t.Fatal("capture render did not bind the entire current reviewed plan")
	}
	after, err := os.ReadFile(p.Layout().checkpointsFile())
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("capture plan mutated checkpoints")
	}
	if _, err := os.Stat(filepath.Join(p.Layout().SecretsClients, "admin.token")); !os.IsNotExist(err) {
		t.Fatal("inactive capture render issued credentials")
	}
	if _, err := validateCapturePlan(p, observing, *plan); err != nil {
		t.Fatal(err)
	}
	tampered := *plan
	tampered.ConfigSHA256 = map[string]string{"platform": strings.Repeat("1", 64)}
	tampered.Digest = tampered.digest()
	if _, err := validateCapturePlan(p, observing, tampered); err == nil {
		t.Fatal("a self-consistent but different capture manifest was accepted")
	}
	stale := *observing
	stale.Digest = strings.Repeat("6", 64)
	if _, err := BuildCapturePlan(p, &stale, opts); err == nil {
		t.Fatal("stale observing review accepted")
	}
}

func TestInactiveCapturePlanSupportsHTTP2AndBindsEdgeTLSRender(t *testing.T) {
	path := writeCustomerProfileFixture(t, false, func(m map[string]any) {
		m["catalog"] = map[string]any{"backend": "postgresql", "postgresql": map[string]any{"schema": "sentry", "runtime_role": "sentry_runtime"}}
		m["archive"] = map[string]any{"adapter": "local", "keys": map[string]any{"provider": "local"}}
		merge(m, referenceFragment(t))
		m["tls"].(map[string]any)["http2"] = true
		m["resources"] = map[string]any{"cgroup_parent": "sentry-first.slice"}
	})
	EngineArch = func() (string, error) { return "amd64", nil }
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	observing, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	active, err := applyProfile(p, observing, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	cp := Checkpoints{Format: CheckpointsFormat, Installation: p.Installation, Activation: ActivationObserving,
		ObservationStart: p.observationStart, Phase: PhasePrepared, PlanDigest: active.Digest, ReviewedDigest: observing.Digest}
	if err := cp.save(p); err != nil {
		t.Fatal(err)
	}
	opts := CapturePlanningOptions{ContainerdRoot: "/containerd", BackupDir: "/backup",
		RequiredBytes: map[string]uint64{}, MinimumDeviceFreeBytes: 30}
	for _, role := range []string{"docker", "containerd", "postgresql_data", "postgresql_wal", "postgresql_socket", "spool", "platform_state",
		"evidence_blobs", "evidence_staging", "archive", "archive_staging", "backup", "frontdoor_state"} {
		opts.RequiredBytes[role] = 10
	}
	plan, err := BuildCapturePlan(p, observing, opts)
	if err != nil {
		t.Fatalf("HTTP/2 observing installation rejected by BuildCapturePlan: %v", err)
	}
	if _, err := validateCapturePlan(p, observing, *plan); err != nil {
		t.Fatalf("HTTP/2 capture plan failed validation: %v", err)
	}
}

func TestInactiveCapturePlanBindsRenderOfBackupSourceScan(t *testing.T) {
	p, observing, opts := preparedCaptureBackupFixture(t, pgprofile.MaterializedBackupV1)
	plan, err := BuildCapturePlan(p, observing, opts)
	if err != nil || plan.BackupSourceScan != pgprofile.MaterializedBackupV1 {
		t.Fatal("inactive render omitted configured backup scan policy", err)
	}
	active := *p
	active.activation = ActivationActive
	catalogConfig := active.PlatformConfig()["catalog"].(map[string]any)
	runtime := catalogConfig["postgresql"].(map[string]any)
	if runtime["backup_source_scan"] != plan.BackupSourceScan || plan.ConfigSHA256["platform"] != sha256Hex(renderJSON(active.PlatformConfig())) {
		t.Fatal("capture plan policy and active runtime do not match")
	}
	wrong := *plan
	wrong.BackupSourceScan = ""
	wrong.Digest = wrong.digest()
	if _, err := validateCapturePlan(p, observing, wrong); err == nil {
		t.Fatal("rehashed plan erased the selected backup mode")
	}
}

func TestCapturePlacementRejectsDriftAndInsufficientSharedHeadroom(t *testing.T) {
	p, observing, opts := preparedCaptureFixture(t)
	plan, err := BuildCapturePlan(p, observing, opts)
	if err != nil {
		t.Fatal(err)
	}
	project := p.composeProject()
	release, err := p.release()
	if err != nil {
		t.Fatal(err)
	}
	pinnedRuntimeLayer, pinnedEdgeLayer := release.Runtime.Image.DiffIDs[0], release.Edge.Image.DiffIDs[0]
	var badVolume, badImage, badLayers bool
	readOnlyPath := ""
	driver, dockerID, tuple := "overlay2", "local-daemon", "qualified-first-tuple"
	var driverStatus [][]string
	available, archiveAvailable := uint64(160), uint64(40)
	splitArchive := false
	walPresent := false
	var wrongWAL, badStaging bool
	inode, walInode := uint64(11), uint64(23)
	liveForeignUser, userAppearsDuringProbe := false, false
	serviceAccessDenied := ""
	var projectDomain string
	probe := captureProbe{
		docker: func(_ context.Context, args ...string) ([]byte, error) {
			switch args[0] {
			case "info":
				return json.Marshal(map[string]any{"ID": dockerID, "DockerRootDir": "/docker", "CgroupDriver": "systemd", "CgroupVersion": "2", "Driver": driver, "DriverStatus": driverStatus, "Architecture": "x86_64"})
			case "image":
				for _, im := range plan.Images {
					if args[len(args)-1] == im.Reference {
						id := im.ConfigDigest
						if badImage {
							id = "other-image"
						}
						layers := []string(nil)
						if im.Service != "postgres" {
							layers = []string{pinnedRuntimeLayer}
							if im.Service == "edge" {
								layers[0] = pinnedEdgeLayer
							}
						}
						if badLayers && im.Service == "runtime" {
							layers = []string{"sha256:" + strings.Repeat("f", 64)}
						}
						return json.Marshal(map[string]any{"Id": id, "Os": "linux", "Architecture": "amd64", "RootFS": map[string]any{"Layers": layers}, "Config": map[string]any{"Env": []string{"PGDATA=/var/lib/postgresql/data"}, "Entrypoint": []string{"docker-entrypoint.sh"}}})
					}
				}
			case "ps":
				if liveForeignUser {
					return []byte(strings.Repeat("a", 64) + "\n"), nil
				}
				return nil, nil
			case "inspect":
				name := project + "_pgdata"
				return json.Marshal([]map[string]any{{
					"Id": strings.Repeat("a", 64), "State": map[string]any{"Running": true, "Status": "running"},
					"Mounts": []map[string]any{{"Type": "volume", "Name": name, "Source": "/volumes/" + name,
						"Destination": "/somewhere", "RW": true}},
				}})
			case "run":
				if strings.Contains(strings.Join(args, " "), "verify-backup-project") {
					if projectDomain == "" {
						return nil, fmt.Errorf("nested PostgreSQL project")
					}
					if !strings.Contains(strings.Join(args, " "), ",readonly,volume-nocopy") {
						t.Fatal("prospective probe could write PGDATA")
					}
					return []byte(projectDomain + "\n"), nil
				}
				if strings.Contains(strings.Join(args, " "), "id -u postgres") {
					return []byte("999 999\n"), nil
				}
				for i, arg := range args {
					if arg == "--user" && args[i+1] == serviceAccessDenied {
						return nil, fmt.Errorf("synthetic directory access denied for service user")
					}
				}
				if userAppearsDuringProbe {
					liveForeignUser = true
				}
				return nil, nil
			case "volume":
				name := args[len(args)-1]
				labels := map[string]string{"com.docker.compose.project": project, "com.docker.compose.volume": strings.TrimPrefix(name, project+"_")}
				if badVolume {
					labels["com.docker.compose.project"] = "foreign"
				}
				return json.Marshal(captureVolume{Name: name, Driver: "local", Scope: "local", Mountpoint: "/volumes/" + name, Labels: labels})
			}
			return nil, fmt.Errorf("unexpected local engine command: %v", args)
		},
		host: func(context.Context, []byte) (*discovery.Eligibility, error) {
			level := preview.LevelCustomerQualified
			if tuple == "" {
				level = preview.LevelEligible
			}
			return &discovery.Eligibility{Status: discovery.StatusEligibleUnqualified, Support: &preview.HostSupport{Level: level, MatchingTuple: tuple}}, nil
		},
		slice: func(context.Context, string) (captureSlice, error) {
			return captureSlice{Path: "/sentry-first.slice", Inode: inode, CPUQuota: 400000, CPUPeriod: 100000,
				EffectiveCPUs: "0-3", MemoryMax: 8 << 30}, nil
		},
		path: func(path string, writable bool) (captureMeasuredTarget, StorageFilesystem, error) {
			if writable && path == readOnlyPath {
				return captureMeasuredTarget{}, StorageFilesystem{}, fmt.Errorf("not writable")
			}
			mount := uint64(21)
			device := "8:1"
			free := available
			if splitArchive && path == filepath.Join(p.Layout().Root, "platform-archive") {
				device, mount, free = "8:2", 22, archiveAvailable
			}
			if strings.HasSuffix(path, "/pg_wal") {
				if !walPresent {
					return captureMeasuredTarget{}, StorageFilesystem{}, os.ErrNotExist
				}
				if wrongWAL {
					mount++
				}
			}
			if badStaging && strings.HasSuffix(path, "/blobs/staging") {
				mount++
			}
			actualInode := inode + 1
			if strings.HasSuffix(path, "/pg_wal") {
				actualInode = walInode
			}
			return captureMeasuredTarget{Path: path, Device: device, MountID: mount, Inode: actualInode},
				StorageFilesystem{Device: device, AvailableBytes: free, TotalBytes: 512}, nil
		},
	}
	check := func(prior *CapturePlacement, want string) *CapturePlacement {
		t.Helper()
		out, err := checkCapturePlacement(t.Context(), project, *plan, prior, probe)
		if want == "" {
			if err != nil {
				t.Fatal(err)
			}
		} else if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want %q, got %v", want, err)
		}
		return out
	}
	first := check(nil, "")
	synthetic := *first
	synthetic.Format = "drost.sentry.synthetic-placement-assessment.v1"
	check(&synthetic, "invalid prior capture placement receipt")
	if len(first.Filesystems) != 1 || first.Filesystems[0].RequiredBytes != 130 || len(first.Filesystems[0].Roles) != 13 ||
		first.WALDirectoryPresent || first.Purpose != "inactive placement only; no supported fit or capture transition" {
		t.Fatalf("unexpected device aggregation: %+v", first)
	}
	t.Run("materialized fit binds and rechecks the PostgreSQL project", func(t *testing.T) {
		ordinary := *plan
		defer func() { *plan = ordinary }()
		plan.BackupSourceScan = pgprofile.MaterializedBackupV1
		plan.Digest = plan.digest()
		check(nil, "scratch must share PGDATA's quota domain")
		projectDomain = "960006:1"
		current := check(nil, "")
		if current.Binding.PostgresBackupProject != projectDomain {
			t.Fatal("accepted placement omitted its verified quota domain")
		}
		projectDomain = "960009:1"
		check(current, "identity changed")
		projectDomain = ""
	})

	walPresent = true
	withWAL := check(first, "")
	if !withWAL.WALDirectoryPresent || withWAL.Binding.WALDirectory == nil ||
		withWAL.Binding.WALDirectory.Inode != walInode || withWAL.BindingSHA256 == first.BindingSHA256 {
		t.Fatal("initialized WAL directory did not become part of the recheck binding")
	}
	wrongWAL = true
	check(first, "outside its reviewed data mount")
	wrongWAL = false

	t.Run("previously seen WAL cannot disappear", func(t *testing.T) {
		walPresent = false
		defer func() { walPresent = true }()
		if _, err := checkCapturePlacement(t.Context(), project, *plan, withWAL, probe); err == nil {
			t.Fatal("a recheck accepted removal of a previously observed pg_wal directory")
		}
	})
	t.Run("previously seen WAL cannot be replaced on the same mount", func(t *testing.T) {
		walInode++
		defer func() { walInode-- }()
		if _, err := checkCapturePlacement(t.Context(), project, *plan, withWAL, probe); err == nil {
			t.Fatal("a recheck accepted a different pg_wal inode on the reviewed data mount")
		}
	})
	t.Run("another live user cannot share PGDATA", func(t *testing.T) {
		liveForeignUser = true
		defer func() { liveForeignUser = false }()
		if _, err := checkCapturePlacement(t.Context(), project, *plan, withWAL, probe); err == nil {
			t.Fatal("a live container shared the labeled PGDATA volume")
		}
	})
	for _, id := range []string{"999:999", fmt.Sprintf("%d:%d", plan.UID, plan.GID)} {
		t.Run("installer access does not establish service access "+id, func(t *testing.T) {
			serviceAccessDenied = id
			defer func() { serviceAccessDenied = "" }()
			if _, err := checkCapturePlacement(t.Context(), project, *plan, withWAL, probe); err == nil ||
				!strings.Contains(err.Error(), "for service identity "+id) {
				t.Fatalf("a writable host probe overrode denied access as service identity %s: %v", id, err)
			}
		})
	}
	t.Run("late volume use is caught before returning the recheck", func(t *testing.T) {
		userAppearsDuringProbe = true
		defer func() { userAppearsDuringProbe, liveForeignUser = false, false }()
		if _, err := checkCapturePlacement(t.Context(), project, *plan, withWAL, probe); err == nil ||
			!strings.Contains(err.Error(), "live container uses") {
			t.Fatalf("a live container appeared during probes: %v", err)
		}
	})

	available = 159
	check(first, "lacks the reviewed allocation")
	available = 160
	splitArchive = true
	split := check(nil, "")
	if len(split.Filesystems) != 2 || split.Filesystems[0].RequiredBytes != 120 || split.Filesystems[1].RequiredBytes != 10 {
		t.Fatalf("split archive bytes used the wrong device: %+v", split.Filesystems)
	}
	archiveAvailable = 39
	check(nil, "device 8:2 lacks the reviewed allocation")
	splitArchive = false
	badStaging = true
	check(first, "same backing mount")
	badStaging = false
	readOnlyPath = p.Layout().GatewayState
	check(first, "not writable")
	readOnlyPath = ""
	badVolume = true
	check(nil, "owned plain-local")
	badVolume = false
	badImage = true
	check(nil, "mismatched pinned")
	badImage = false
	tuple = ""
	check(nil, "customer-qualified host tuple")
	tuple = "qualified-first-tuple"
	t.Run("checked containerd overlayfs reaches placement when qualified", func(t *testing.T) {
		driver, driverStatus = "overlayfs", [][]string{{"driver-type", captureContainerdStore}}
		defer func() { driver, driverStatus, tuple = "overlay2", nil, "qualified-first-tuple" }()
		out, err := checkCapturePlacement(t.Context(), project, *plan, nil, probe)
		if err != nil || out.Binding.StorageDriver != "overlayfs" || out.Binding.ImageStore != captureContainerdStore {
			t.Fatalf("checked backend missing from receipt: %+v %v", out, err)
		}
		if _, err := checkCapturePlacement(t.Context(), project, *plan, first, probe); err == nil || !strings.Contains(err.Error(), "identity changed") {
			t.Fatalf("receipt admitted a backend change: %v", err)
		}
		tuple = ""
		if _, err := checkCapturePlacement(t.Context(), project, *plan, nil, probe); err == nil || !strings.Contains(err.Error(), "customer-qualified") {
			t.Fatalf("unqualified overlayfs must still be rejected: %v", err)
		}
		driverStatus = nil
		if _, err := checkCapturePlacement(t.Context(), project, *plan, nil, probe); err == nil || !strings.Contains(err.Error(), "marker disagree") {
			t.Fatalf("overlayfs without containerd marker must be rejected: %v", err)
		}
	})
	t.Run("runtime image with different layer bytes is refused", func(t *testing.T) {
		badLayers = true
		defer func() { badLayers = false }()
		if _, err := checkCapturePlacement(t.Context(), project, *plan, nil, probe); err == nil {
			t.Fatal("accepted released image ID with different layer identity")
		}
	})
	dockerID = "different-engine"
	check(first, "identity changed")
	dockerID = "local-daemon"
	inode++
	check(first, "identity changed")
	_ = check(nil, "") // a fresh review can inspect the different target
}
