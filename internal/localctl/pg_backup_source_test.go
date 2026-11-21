package localctl

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/pgprofile"
)

func TestManagedBackupSourcePolicyIsReviewedAndRendered(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, func(m map[string]any) {
		m["catalog"] = map[string]any{"backend": "postgresql", "postgresql": map[string]any{
			"compose": true, "schema": "sentry", "runtime_role": "sentry_runtime", "resource_profile": pgprofile.CapacityV2,
			"backup_source_scan": pgprofile.MaterializedBackupV1,
		}}
	}))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg := p.platformCatalogConfig()["postgresql"].(map[string]any)
	if cfg["backup_source_scan"] != pgprofile.MaterializedBackupV1 {
		t.Fatal("reviewed backup source policy missing from platform config")
	}
	data, err := os.ReadFile(p.Path())
	if err != nil {
		t.Fatal(err)
	}
	var profile map[string]any
	if err := json.Unmarshal(data, &profile); err != nil {
		t.Fatal(err)
	}
	delete(profile["catalog"].(map[string]any)["postgresql"].(map[string]any), "backup_source_scan")
	if err := os.WriteFile(p.Path(), renderJSON(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err = LoadProfile(p.Path())
	if err != nil {
		t.Fatal(err)
	}
	prior, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg = p.platformCatalogConfig()["postgresql"].(map[string]any)
	if _, found := cfg["backup_source_scan"]; found || prior.Digest == plan.Digest {
		t.Fatal("existing plan did not retain its configuration or policy was not digest-bound")
	}
	pg := p.postgres()
	pg.BackupSourceScan = pgprofile.MaterializedBackupV1
	pg.Compose = false
	if validation := p.validateCatalog(); len(validation) == 0 || !strings.Contains(validation[0].Error(), "backup_source_scan") {
		t.Fatal("managed backup source policy accepted an external database", validation)
	}
}

func TestManagedBackupSourcePolicyRequiresSignedCapability(t *testing.T) {
	previousFeatures := testPlatformFeatures
	testPlatformFeatures = nil
	t.Cleanup(func() { testPlatformFeatures = previousFeatures })
	p, err := LoadProfile(writeCustomerProfile(t, func(m map[string]any) {
		m["catalog"] = map[string]any{"backend": "postgresql", "postgresql": map[string]any{
			"compose": true, "schema": "sentry", "runtime_role": "sentry_runtime",
			"backup_source_scan": pgprofile.MaterializedBackupV1,
		}}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildPlan(p); err == nil || !strings.Contains(err.Error(), "does not advertise support for catalog.postgresql.backup_source_scan") {
		t.Fatalf("old signed release accepted the new backup policy: %v", err)
	}
}

// Run the real install/upgrade PostgreSQL preparation on a local cached
// stock image when explicitly requested. Networking and pulling are
// disabled in this disposable Compose project.
func TestManagedBackupScratchOnFreshAndExistingDatabase(t *testing.T) {
	image := os.Getenv("SENTRY_LOCAL_PG_BACKUP_IMAGE")
	if image == "" {
		t.Skip("set SENTRY_LOCAL_PG_BACKUP_IMAGE to the cached local PostgreSQL 17 image")
	}
	for _, fresh := range []bool{true, false} {
		t.Run(fmt.Sprintf("fresh=%t", fresh), func(t *testing.T) {
			p, err := LoadProfile(writeCustomerProfileFixture(t, false, func(m map[string]any) {
				m["installation"] = fmt.Sprintf("pg-backup-%d", time.Now().UnixNano())
				m["catalog"] = map[string]any{"backend": "postgresql", "postgresql": map[string]any{
					"compose": true, "schema": "sentry", "runtime_role": "sentry_runtime", "resource_profile": pgprofile.CapacityV2,
				}}
			}))
			if err != nil {
				t.Fatal(err)
			}
			if fresh {
				p.postgres().BackupSourceScan = pgprofile.MaterializedBackupV1
			}
			if err := os.MkdirAll(p.Layout().SecretsPlatform, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := p.preparePostgres(func(string, string) {}); err != nil {
				t.Fatal(err)
			}
			services, volumes := p.composePostgresServices(composeService{}, func(src, dst, mode string) string {
				return src + ":" + dst + ":" + mode
			})
			pg := services["postgres"]
			pg.Networks = nil
			pg.NetworkMode, pg.Image, pg.PullPolicy = "none", image, "never"
			cmd := pg.Command
			if len(cmd) != 11 || strings.Join(cmd, " ") != "postgres -c listen_addresses= -c shared_buffers=2GB -c max_wal_size=16GB -c checkpoint_timeout=15min -c wal_compression=lz4" {
				t.Fatal("accepted resource profile settings changed", cmd)
			}
			path := composeFile(p)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			manifest := composeManifest{Name: p.composeProject(), Networks: map[string]any{}, Services: map[string]composeService{"postgres": pg}, Volumes: volumes}
			if err := os.WriteFile(path, renderJSON(manifest), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := composeRun(p, io.Discard, "down", "--volumes"); err != nil {
					t.Error(err)
				}
			})
			execPG := func(user, password, query string) string {
				t.Helper()
				var stdout bytes.Buffer
				if err := composeRun(p, &stdout, "exec", "-T", "postgres", "sh", "-c",
					`PGPASSWORD="$(cat "/run/sentry-postgres/$2.pw")" exec psql -X -h /var/run/postgresql -U "$1" -d sentry -v ON_ERROR_STOP=1 -Atc "$3"`,
					"fixture", user, password, query); err != nil {
					t.Fatalf("private role command: %s %v", stdout.String(), err)
				}
				return strings.TrimSpace(stdout.String())
			}
			prepare := func() {
				t.Helper()
				var out bytes.Buffer
				if err := prepareComposeDatabase(p, &out); err != nil {
					t.Fatalf("stock PostgreSQL preparation: %s %v", out.String(), err)
				}
			}
			verify := func(want string) {
				t.Helper()
				if got := execPG("sentry_runtime", "runtime", "SELECT current_setting('temp_file_limit'),has_parameter_privilege('temp_file_limit','SET')"); got != want+"|f" {
					t.Fatalf("runtime cap/authority = %s, want %s|f", got, want)
				}
				if got := execPG("sentry_owner", "owner", "SHOW temp_file_limit"); got != "-1" {
					t.Fatalf("dedicated cap affected another database role: %s", got)
				}
			}
			prepare()
			if !fresh {
				verify("-1")
				origin := execPG("sentry_owner", "owner", "SELECT pg_postmaster_start_time()")
				execPG("sentry_owner", "owner", "CREATE TABLE durable_install_marker(n int); INSERT INTO durable_install_marker VALUES (7)")
				p.postgres().BackupSourceScan = pgprofile.MaterializedBackupV1
				prepare()
				if got := execPG("sentry_owner", "owner", "SELECT pg_postmaster_start_time()"); got != origin {
					t.Fatal("upgrade restarted the existing PostgreSQL")
				}
				if got := execPG("sentry_owner", "owner", "SELECT n FROM durable_install_marker"); got != "7" {
					t.Fatal("upgrade did not use the original database")
				}
			}
			verify("3GB")
			var container bytes.Buffer
			if err := composeRun(p, &container, "ps", "--quiet", "postgres"); err != nil {
				t.Fatal(err)
			}
			pgID := strings.TrimSpace(container.String())
			docker := func(ctx context.Context, args ...string) ([]byte, error) {
				return exec.CommandContext(ctx, "docker", args...).CombinedOutput()
			}
			identity, err := probePostgresIdentity(t.Context(), docker, image)
			if err != nil {
				t.Fatal(err)
			}
			project, err := probeCaptureBackupProject(t.Context(), docker, capturePostgresImage{id: image, identity: identity},
				p.composeProject()+"_"+composePGData)
			if err != nil || project != "0:0" {
				t.Fatal("stock PostgreSQL project-domain probe refused", project, err)
			}
			effects := captureComposeEffects{active: p,
				review: captureReviewFiles{Plan: CapturePlan{BackupSourceScan: pgprofile.MaterializedBackupV1},
					Placement: CapturePlacement{Binding: capturePlacementBinding{PostgresBackupProject: project}}},
				probe: captureProbe{docker: docker},
			}
			if err := effects.verifyFittedBackupSource(t.Context(), pgID); err != nil {
				t.Fatal("qualified runtime PostgreSQL backing or cap refused", err)
			}
			execPG("sentry_owner", "owner", "ALTER ROLE sentry_runtime IN DATABASE sentry SET temp_file_limit='512MB'")
			prepare()
			verify("512MB")
			if err := effects.verifyFittedBackupSource(t.Context(), pgID); err == nil {
				t.Fatal("tighter runtime cap received the unmatched materialized fit")
			}
		})
	}
}
