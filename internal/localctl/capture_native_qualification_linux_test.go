//go:build linux && amd64

package localctl

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/deps"
	"github.com/drost-ai/sentry/internal/release"
)

const nativeCaptureAssessmentFormat = "drost.sentry.synthetic-placement-assessment.v1"

// The test is only run explicitly against an owner-approved empty fixture
// directory. It cannot issue an installer's placement receipt.
func TestNativeContainerdCaptureAssessment(t *testing.T) {
	root := os.Getenv("SENTRY_NATIVE_ASSESSMENT_ROOT")
	if root == "" {
		t.Skip("requires an isolated native Docker fixture")
	}
	ctx := t.Context()
	bundle := nativeAssessmentEnv(t, "SENTRY_NATIVE_ASSESSMENT_BUNDLE")
	policySource := nativeAssessmentEnv(t, "SENTRY_NATIVE_ASSESSMENT_POLICY")
	wantManifest := nativeAssessmentEnv(t, "SENTRY_NATIVE_ASSESSMENT_MANIFEST_SHA")
	containerdRoot := nativeAssessmentEnv(t, "SENTRY_NATIVE_ASSESSMENT_CONTAINERD")
	slice := nativeAssessmentEnv(t, "SENTRY_NATIVE_ASSESSMENT_SLICE")
	parts := strings.Split(nativeAssessmentEnv(t, "SENTRY_NATIVE_ASSESSMENT_SERVICE_USER"), ":")
	if len(parts) != 2 {
		t.Fatal("expected the recorded numeric service credentials")
	}
	service, err := parseCaptureIdentity(parts[0], parts[1])
	if err != nil {
		t.Fatal(err)
	}
	names, err := os.ReadDir(root)
	if err != nil || len(names) != 0 || !filepath.IsAbs(root) || !strings.HasPrefix(filepath.Base(root), "sentry-native-placement-") {
		t.Fatalf("assessment requires a fresh owned synthetic fixture directory: %v", err)
	}
	project := filepath.Base(root)
	probe := defaultCaptureProbe()
	engine, _, err := readCaptureEngine(ctx, probe.docker)
	if err != nil || engine.imageStore != captureContainerdStore {
		t.Fatalf("expected native containerd backend: %v", err)
	}
	const floor = 50 << 30
	const need = 64 << 20
	for _, path := range []string{root, engine.DockerRootDir, containerdRoot} {
		_, fs, err := inspectInactiveCapturePath(path, true)
		if err != nil || fs.AvailableBytes < floor+need {
			t.Fatalf("assessment free-space preflight %s: %+v %v", path, fs, err)
		}
		t.Logf("pre-mutation headroom %s: device %s, available %d bytes, minimum %d bytes", path, fs.Device, fs.AvailableBytes, floor+need)
	}
	if _, err := checkCapturePlacement(ctx, project, CapturePlan{}, nil, probe); err == nil ||
		!strings.Contains(err.Error(), "exact customer-qualified host tuple") {
		t.Fatalf("normal preflight must still refuse this host: %v", err)
	}
	t.Log("normal customer preflight refused the unqualified tuple")
	raw, err := os.ReadFile(policySource)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := release.DecodeTrustPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	verified, _, err := release.VerifyDir(bundle, "amd64", policy)
	if err != nil || verified.Digest != wantManifest {
		t.Fatalf("signed release verification: %v", err)
	}
	plan := CapturePlan{Slice: slice, ReleaseManifestSHA256: verified.Digest, MinimumDeviceFreeBytes: floor,
		UID: int(service.UID), GID: int(service.GID)}
	for _, a := range verified.Manifest.Artifacts {
		if a.Arch == "amd64" && (a.Name == "runtime" || a.Name == "edge") {
			plan.Images = append(plan.Images, captureImage{Service: a.Name, Reference: a.Image.Reference,
				ConfigDigest: a.Image.ConfigDigest, ManifestDigest: a.Image.ManifestDigest, DiffIDs: a.Image.DiffIDs})
		}
	}
	doc, found := verified.Manifest.Document("runtime-dependencies")
	if !found {
		t.Fatal("signed release lacks pinned dependencies")
	}
	raw, err = os.ReadFile(filepath.Join(bundle, doc.File))
	if err != nil {
		t.Fatal(err)
	}
	dependencies, err := deps.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	pg, platform, err := dependencies.Find("postgresql", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	plan.Images = append(plan.Images, captureImage{Service: "postgres", Reference: pg.LocalReference(platform),
		ConfigDigest: platform.ConfigDigest, ManifestDigest: platform.ManifestDigest})
	if len(plan.Images) != 3 {
		t.Fatal("expected runtime, edge and dependency native pins")
	}
	data := nativeFixtureVolume(t, probe.docker, project, "pgdata")
	socket := nativeFixtureVolume(t, probe.docker, project, "pgsocket")
	postgres, err := probePostgresIdentity(ctx, probe.docker, pg.LocalReference(platform))
	if err != nil {
		t.Fatal(err)
	}
	setAccess := func(path string, uid, gid uint32) {
		t.Helper()
		if err := os.Chown(path, int(uid), int(gid)); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	setAccess(data.Mountpoint, postgres.UID, postgres.GID)
	setAccess(socket.Mountpoint, postgres.UID, postgres.GID)
	plan.Targets = []captureTarget{
		{Role: "docker"},
		{Role: "containerd", Path: containerdRoot},
		{Role: "postgresql_data", Service: "postgres", Volume: data.Name, Writable: true},
		{Role: "postgresql_wal", Service: "postgres", Volume: data.Name, Writable: true},
		{Role: "postgresql_socket", Service: "postgres", Volume: socket.Name, Writable: true},
	}
	for _, entry := range []struct{ role, rel string }{
		{"spool", "spool"}, {"platform_state", "state"}, {"evidence_blobs", "state/blobs"},
		{"evidence_staging", "state/blobs/staging"}, {"archive", "archive"}, {"archive_staging", "state/archive-staging"},
		{"backup", "backup"}, {"frontdoor_state", "frontdoor"},
	} {
		path := filepath.Join(root, entry.rel)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		setAccess(path, service.UID, service.GID)
		plan.Targets = append(plan.Targets, captureTarget{Role: entry.role, Path: path, Writable: true})
	}
	for i := range plan.Targets {
		plan.Targets[i].RequiredBytes = 1 << 20
	}
	plan.Digest = plan.digest()
	measure := func(prior *CapturePlacement, refusal string) *CapturePlacement {
		t.Helper()
		start := &CapturePlacement{Format: nativeCaptureAssessmentFormat, Purpose: "synthetic host-support evidence"}
		report, err := measureCapturePlacement(ctx, project, plan, prior, probe, engine, start)
		if refusal != "" {
			if err == nil || !strings.Contains(err.Error(), refusal) {
				t.Fatalf("expected %q, got %v", refusal, err)
			}
			t.Logf("refusal: %v", err)
		} else if err != nil {
			t.Fatal(err)
		}
		return report
	}
	first := measure(nil, "")
	if first.WALDirectoryPresent {
		t.Fatal("fresh volume unexpectedly held WAL")
	}
	wal := filepath.Join(data.Mountpoint, "pg_wal")
	if err := os.Mkdir(wal, 0700); err != nil {
		t.Fatal(err)
	}
	setAccess(wal, postgres.UID, postgres.GID)
	second := measure(first, "")
	if !second.WALDirectoryPresent || second.Binding.WALDirectory == nil {
		t.Fatal("legitimate WAL creation did not bind its identity")
	}

	if err := os.Rename(wal, wal+".original"); err != nil {
		t.Fatal(err)
	}
	measure(second, "WAL directory disappeared")
	if err := os.Mkdir(wal, 0700); err != nil {
		t.Fatal(err)
	}
	setAccess(wal, postgres.UID, postgres.GID)
	measure(second, "WAL directory was replaced")
	if err := os.Remove(wal); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(wal+".original", wal); err != nil {
		t.Fatal(err)
	}

	setAccess(socket.Mountpoint, 0, 0)
	measure(second, "for service identity "+postgres.String())
	setAccess(socket.Mountpoint, postgres.UID, postgres.GID)
	gateway := filepath.Join(root, "spool")
	setAccess(gateway, 0, 0)
	measure(second, "for service identity "+service.String())
	setAccess(gateway, service.UID, service.GID)

	busy := project + "-volume-user"
	out, err := probe.docker(ctx, "run", "--detach", "--rm", "--name", busy, "--pull", "never", "--network", "none",
		"--read-only", "--cap-drop", "ALL", "--user", postgres.String(), "--entrypoint", "/usr/bin/sleep", "--mount",
		"type=volume,source="+data.Name+",target=/var/lib/postgresql/data,readonly,volume-nocopy", plan.Images[2].Reference, "35")
	if err != nil {
		t.Fatal(err)
	}
	id := strings.TrimSpace(string(out))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, _ = probe.docker(ctx, "stop", "--time", "1", id)
	})
	actual, err := probeStagedPostgresIdentity(ctx, probe.docker, id, postgres)
	if err != nil || actual != postgres {
		t.Fatalf("namespace PID 1 credentials: %v %v", actual, err)
	}
	t.Logf("independently read effective UID/GID %s from a synthetic PID 1", actual)
	measure(second, "live container uses a reviewed PostgreSQL volume")
	if _, err := probe.docker(ctx, "stop", "--time", "1", id); err != nil {
		t.Fatal(err)
	}
	final := measure(second, "")
	assertNativeFixtureEmpty(t, root)
	assertNativeFixtureEmpty(t, data.Mountpoint)
	assertNativeFixtureEmpty(t, socket.Mountpoint)
	encoded, err := json.Marshal(final)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("synthetic assessment receipt: %s", encoded)
}

func nativeAssessmentEnv(t *testing.T, key string) string {
	t.Helper()
	value := os.Getenv(key)
	if value == "" {
		t.Fatalf("missing %s", key)
	}
	return value
}

func nativeFixtureVolume(t *testing.T, docker storageCommand, project, role string) captureVolume {
	t.Helper()
	name := project + "_" + role
	ctx := t.Context()
	if _, err := docker(ctx, "volume", "inspect", name); err == nil {
		t.Fatal("refused to reuse a fixture volume")
	}
	if _, err := docker(ctx, "volume", "create", "--label", "com.docker.compose.project="+project,
		"--label", "com.docker.compose.volume="+role, name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, err := docker(ctx, "volume", "rm", name); err != nil {
			t.Errorf("remove fixture volume %s: %v", name, err)
		}
	})
	volume, err := readCaptureVolume(ctx, docker, project, name)
	if err != nil {
		t.Fatal(err)
	}
	return volume
}

func assertNativeFixtureEmpty(t *testing.T, root string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			t.Errorf("unexpected fixture entry %s", path)
			return io.ErrUnexpectedEOF
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
