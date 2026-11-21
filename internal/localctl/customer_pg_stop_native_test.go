package localctl

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Exercise the shipped customer stop entry with a real stock database and
// the older generated manifest. A deliberately suspended checkpointer makes
// the former twelve-second forced-stop behavior distinguishable on idle hardware.
func TestNativeCustomerPostgresStopBeyondOldGrace(t *testing.T) {
	image := os.Getenv("SENTRY_NATIVE_PG_STOP_IMAGE")
	if image == "" {
		t.Skip("set SENTRY_NATIVE_PG_STOP_IMAGE to an already loaded stock PostgreSQL 17 image")
	}
	p := managedStopProfile(t)
	p.Installation = "pg-stop-native-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	file := composeFile(p)
	for _, dir := range []string{filepath.Dir(file), p.Layout().postgresSecrets()} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"owner.pw", "runtime.pw"} {
		if err := os.WriteFile(filepath.Join(p.Layout().postgresSecrets(), name), []byte("disposable-test-password\n"), 0o400); err != nil {
			t.Fatal(err)
		}
	}
	services, volumes := p.composePostgresServices(composeService{}, mountSpec)
	pg := services["postgres"]
	pg.Image, pg.PullPolicy, pg.StopGracePeriod, pg.StopSignal = image, "never", "", ""
	pg.Networks, pg.NetworkMode, pg.Labels = nil, "none", customerLabels(p, "postgres")
	idle := composeService{Image: image, PullPolicy: "never", NetworkMode: "none", Command: []string{"sleep", "infinity"}, SecurityOpt: []string{"no-new-privileges:true"}}
	platform, gateway := idle, idle
	platform.DependsOn, gateway.DependsOn = []string{"postgres"}, []string{"platform"}
	manifest := composeManifest{Name: p.composeProject(), Volumes: volumes, Networks: map[string]any{},
		Services: map[string]composeService{"postgres": pg, "platform": platform, "gateway": gateway}}
	if err := os.WriteFile(file, renderJSON(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := upgradeDocker("image", "inspect", image); err != nil {
		t.Fatal("offline stock PostgreSQL image was not loaded: ", err)
	}
	projectStopped := false
	t.Cleanup(func() {
		if !projectStopped {
			if err := composeProjectRun(p.composeProject(), file, io.Discard, "down"); err != nil {
				t.Error(err)
			}
		}
		// Remove only this disposable project's own two possible volumes.
		list, err := upgradeDocker("volume", "ls", "-q", "--filter", "label=com.docker.compose.project="+p.composeProject())
		if err != nil {
			t.Error(err)
			return
		}
		for _, volume := range strings.Fields(string(list)) {
			if volume != p.composeProject()+"_"+composePGData && volume != p.composeProject()+"_"+composePGSocket {
				t.Errorf("unexpected disposable project volume %q", volume)
				continue
			}
			if _, err := upgradeDocker("volume", "rm", volume); err != nil {
				t.Error(err)
			}
		}
	})
	if err := composeProjectRun(p.composeProject(), file, os.Stderr, "up", "-d"); err != nil {
		t.Fatal(err)
	}
	idBytes, err := upgradeDocker("ps", "-q", "--no-trunc", "--filter", "label=com.docker.compose.project="+p.composeProject(),
		"--filter", "label=com.docker.compose.service=postgres", "--format", "{{.ID}}")
	if err != nil {
		t.Fatal(err)
	}
	id := strings.TrimSpace(string(idBytes))
	if len(id) != 64 {
		t.Fatal("missing exact scoped PostgreSQL container")
	}
	command := `export PGPASSWORD="$(cat /run/sentry-postgres/owner.pw)"; exec psql -XwqAt -h /var/run/postgresql -U sentry_owner -d sentry -v ON_ERROR_STOP=1 -c "$1"`
	sql := func(statement string) ([]byte, error) {
		return upgradeDocker("exec", id, "sh", "-ec", command, "pg-stop-test", statement)
	}
	var checkpointer int
	until := time.Now().Add(30 * time.Second)
	for time.Now().Before(until) {
		out, queryErr := sql("SELECT pid FROM pg_stat_activity WHERE backend_type='checkpointer'")
		if queryErr == nil {
			checkpointer, err = strconv.Atoi(strings.TrimSpace(string(out)))
			if err == nil && checkpointer > 1 {
				break
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if checkpointer <= 1 {
		t.Fatal("the stock checkpointer did not become ready")
	}
	if _, err := sql("CREATE TABLE sample AS SELECT i, repeat(md5(i::text), 64) FROM generate_series(1, 20000) i"); err != nil {
		t.Fatal(err)
	}
	pid := strconv.Itoa(checkpointer)
	pause := `kill -STOP "$1"; sleep 18; kill -CONT "$1"`
	if _, err := upgradeDocker("exec", "-d", "--user", "999:999", id, "sh", "-ec", pause, "pg-stop-test", pid); err != nil {
		t.Fatal(err)
	}
	status, err := upgradeDocker("exec", id, "sh", "-ec", `awk '/^State:/ { print $2 }' "/proc/$1/status"`, "pg-stop-test", pid)
	if err != nil || strings.TrimSpace(string(status)) != "T" {
		t.Fatalf("the native checkpointer delay was not established: %q %v", status, err)
	}
	started := time.Now()
	if err := StopCustomer(p, false, os.Stderr); err != nil {
		t.Fatal(err)
	}
	projectStopped = true
	elapsed := time.Since(started)
	if elapsed <= 12*time.Second || elapsed >= managedPostgresStopGrace {
		t.Fatalf("elapsed close did not distinguish the old limit: %s", elapsed)
	}
	proof, err := os.ReadFile(filepath.Join(p.Layout().Root, "postgresql-last-shutdown.json"))
	if err != nil || !strings.Contains(string(proof), id) || !strings.Contains(string(proof), `"database_cluster_state": "shut down"`) {
		t.Fatalf("owned native clean shutdown proof missing: %v", err)
	}
	t.Logf("stock native PostgreSQL exited and reopened clean pg_control after %s", elapsed.Round(time.Millisecond))
}
