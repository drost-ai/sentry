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
	"github.com/drost-ai/sentry/internal/preview"
)

func preparedCaptureFixture(t *testing.T) (*Profile, *Plan, CapturePlanningOptions) {
	t.Helper()
	path := writeCustomerProfileFixture(t, false, func(m map[string]any) {
		m["catalog"] = map[string]any{"backend": "postgresql", "postgresql": map[string]any{"schema": "sentry", "runtime_role": "sentry_runtime"}}
		m["archive"] = map[string]any{"adapter": "local", "keys": map[string]any{"provider": "local"}}
		merge(m, referenceFragment(t))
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

func TestCapturePlacementRejectsDriftAndInsufficientSharedHeadroom(t *testing.T) {
	p, observing, opts := preparedCaptureFixture(t)
	plan, err := BuildCapturePlan(p, observing, opts)
	if err != nil {
		t.Fatal(err)
	}
	project := p.composeProject()
	var badVolume, badImage bool
	readOnlyPath := ""
	driver, dockerID, tuple := "overlay2", "local-daemon", "qualified-first-tuple"
	available, archiveAvailable := uint64(160), uint64(40)
	splitArchive := false
	walPresent := false
	var wrongWAL, badStaging bool
	inode := uint64(11)
	probe := captureProbe{
		docker: func(_ context.Context, args ...string) ([]byte, error) {
			switch args[0] {
			case "info":
				return json.Marshal(map[string]string{"ID": dockerID, "DockerRootDir": "/docker", "CgroupDriver": "systemd", "CgroupVersion": "2", "Driver": driver})
			case "image":
				for _, im := range plan.Images {
					if args[len(args)-1] == im.Reference {
						id := im.ConfigDigest
						if badImage {
							id = "other-image"
						}
						return json.Marshal(map[string]any{"Id": id, "Architecture": "amd64", "Config": map[string]any{"Env": []string{"PGDATA=/var/lib/postgresql/data"}}})
					}
				}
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
		host: func(context.Context) (*discovery.Eligibility, error) {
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
			return captureMeasuredTarget{Path: path, Device: device, MountID: mount, Inode: inode + 1},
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
	if len(first.Filesystems) != 1 || first.Filesystems[0].RequiredBytes != 130 || len(first.Filesystems[0].Roles) != 13 ||
		first.WALDirectoryPresent || first.Purpose != "inactive placement only; no supported fit or capture transition" {
		t.Fatalf("unexpected device aggregation: %+v", first)
	}
	walPresent = true
	if !check(first, "").WALDirectoryPresent {
		t.Fatal("WAL recheck missed the initialized directory")
	}
	wrongWAL = true
	check(first, "outside its reviewed data mount")
	wrongWAL = false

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
	driver = "overlayfs"
	check(nil, "overlay2 Docker daemon")
	driver = "overlay2"
	dockerID = "different-engine"
	check(first, "identity changed")
	dockerID = "local-daemon"
	inode++
	check(first, "identity changed")
	_ = check(nil, "") // a fresh review can inspect the different target
}
