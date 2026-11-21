package localctl

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/deps"
	"github.com/drost-ai/sentry/internal/release"
)

const (
	managedPostgresStopGrace = 2 * time.Minute
	managedPostgresDataDir   = "/var/lib/postgresql/data"
	managedPostgresControl   = "/usr/lib/postgresql/17/bin/pg_controldata"
)

// The engine must have its full fast-shutdown grace before the command's
// transport deadline. The inspected stock StopSignal is SIGINT, including
// on older Docker clients that do not expose a stop signal override.
var managedPostgresFastStop = func(container string) error {
	_, err := boundedDocker(managedPostgresStopGrace+15*time.Second, "stop", "--time",
		strconv.FormatInt(int64(managedPostgresStopGrace/time.Second), 10), container)
	return err
}

type managedPostgresState struct {
	ID, Image, Created string
	RestartCount       int
	State              struct {
		Status, StartedAt, FinishedAt string
		Running, OOMKilled            bool
		ExitCode                      int
	}
	Config struct {
		Image, StopSignal string
		Labels            map[string]string
		Cmd               []string
	}
	Mounts []struct {
		Name, Type, Destination string
		RW                      bool
	}
}

func (p *Profile) inspectManagedPostgres(id, image string) (managedPostgresState, error) {
	var c managedPostgresState
	raw, err := upgradeDocker("inspect", "--type", "container", id)
	if err != nil {
		return c, err
	}
	var rows []managedPostgresState
	if err := json.Unmarshal(raw, &rows); err != nil || len(rows) != 1 {
		return c, errors.New("invalid managed PostgreSQL observation")
	}
	c = rows[0]
	if c.ID != id || len(c.ID) != 64 || c.Image == "" || c.Created == "" || c.Config.Image != image ||
		c.Config.StopSignal != "SIGINT" || len(c.Config.Cmd) < 3 || !equalStrings(c.Config.Cmd[:3], []string{"postgres", "-c", "listen_addresses="}) {
		return c, errors.New("managed PostgreSQL does not match its installed image, command and fast-shutdown signal")
	}
	for key, expected := range map[string]string{
		"com.docker.compose.project":   p.composeProject(),
		"com.docker.compose.service":   "postgres",
		"ai.drost.sentry.installation": p.Installation,
		"ai.drost.sentry.component":    "postgres",
	} {
		if c.Config.Labels[key] != expected {
			return c, fmt.Errorf("managed PostgreSQL ownership label %s differs", key)
		}
	}
	volumes := 0
	for _, mount := range c.Mounts {
		if mount.Destination != managedPostgresDataDir {
			continue
		}
		if mount.Type != "volume" || mount.Name != p.composeProject()+"_"+composePGData || !mount.RW {
			return c, errors.New("managed PostgreSQL does not mount its owned data volume")
		}
		volumes++
	}
	if volumes != 1 {
		return c, errors.New("managed PostgreSQL does not have one owned data volume")
	}
	return c, nil
}

type managedPostgresShutdownProof struct {
	Format        string `json:"format"`
	Installation  string `json:"installation"`
	ContainerID   string `json:"container_id"`
	Image         string `json:"image"`
	Volume        string `json:"volume"`
	FinishedAt    string `json:"finished_at"`
	ExitCode      int    `json:"exit_code"`
	ControlState  string `json:"database_cluster_state"`
	ControlSHA256 string `json:"control_stdout_sha256"`
}

func postgresDependencyIdentifies(platform deps.Platform, image string) bool {
	pinned := release.Image{ConfigDigest: platform.ConfigDigest, ManifestDigest: platform.ManifestDigest}
	return pinned.Identifies(image)
}

func (p *Profile) requireManagedPostgresDependency(image string) error {
	// The built-in lock covers the supported older installations as well.
	// Stopping one of those must not depend on keeping its release archive
	// available. Release-specific locks still use their normal verification.
	builtIn, err := deps.Decode(deps.Builtin())
	if err != nil {
		return err
	}
	for _, arch := range []string{"amd64", "arm64"} {
		if _, platform, err := builtIn.Find("postgresql", arch); err == nil && postgresDependencyIdentifies(platform, image) {
			return nil
		}
	}
	_, platform, err := p.dependencyImage("postgresql")
	if err != nil {
		return fmt.Errorf("verify the managed PostgreSQL dependency before stopping: %w", err)
	}
	if !postgresDependencyIdentifies(platform, image) {
		return errors.New("managed PostgreSQL is not a pinned dependency image")
	}
	return nil
}

func cleanPostgresControl(raw []byte) bool {
	matches := 0
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if ok && key == "Database cluster state" {
			if strings.TrimSpace(value) != "shut down" {
				return false
			}
			matches++
		}
	}
	return matches == 1
}

// stopCustomerRuntime also supports existing generated manifests that predate
// the configured PostgreSQL grace. Confirm the exact catalog before removing
// any remaining Compose containers so a failed stop keeps its evidence.
func (p *Profile) stopCustomerRuntime(out io.Writer) error {
	file := composeFile(p)
	config, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		var manifest composeManifest
		if err := json.Unmarshal(config, &manifest); err != nil {
			return fmt.Errorf("read installed Compose manifest: %w", err)
		}
		// Use the installed manifest. The caller's current profile may have
		// been edited since it created the running project.
		if pg, declared := manifest.Services["postgres"]; declared {
			if manifest.Name != p.composeProject() || pg.Image == "" {
				return errors.New("installed Compose manifest does not contain the owned PostgreSQL service")
			}
			if err := p.closeManagedPostgres(file, pg.Image, out); err != nil {
				return err
			}
		}
	}
	return composeProjectRun(p.composeProject(), file, out, "down")
}

func (p *Profile) closeManagedPostgres(file, image string, out io.Writer) error {
	raw, err := upgradeDocker("ps", "-a", "--no-trunc", "--filter", "label=com.docker.compose.project="+p.composeProject(),
		"--filter", "label=com.docker.compose.service=postgres", "--format", "{{.ID}}")
	if err != nil {
		return err
	}
	ids := strings.Fields(string(raw))
	if len(ids) == 0 {
		return nil
	}
	if len(ids) != 1 {
		return errors.New("multiple managed PostgreSQL containers require reconciliation before stopping")
	}
	before, err := p.inspectManagedPostgres(ids[0], image)
	if err != nil {
		return err
	}
	if err := p.requireManagedPostgresDependency(before.Image); err != nil {
		return err
	}
	if before.State.Status == "created" && !before.State.Running {
		// No PostgreSQL process has owned this new container yet.
		return nil
	}
	if before.State.Running {
		if err := composeProjectRun(p.composeProject(), file, out, "stop", "gateway", "platform"); err != nil {
			return err
		}
		live, err := p.inspectManagedPostgres(before.ID, image)
		if err != nil {
			return err
		}
		if !live.State.Running || live.Image != before.Image || live.Created != before.Created ||
			live.State.StartedAt != before.State.StartedAt || live.RestartCount != before.RestartCount {
			return errors.New("managed PostgreSQL changed while its writers were stopping")
		}
		if err := managedPostgresFastStop(before.ID); err != nil {
			return err
		}
	}
	after, err := p.inspectManagedPostgres(before.ID, image)
	if err != nil {
		return err
	}
	if after.State.Running || after.State.Status != "exited" || after.State.ExitCode != 0 || after.State.OOMKilled ||
		after.Image != before.Image || after.Created != before.Created || after.State.StartedAt != before.State.StartedAt ||
		after.RestartCount != before.RestartCount || after.State.FinishedAt == "" {
		return errors.New("managed PostgreSQL did not stop cleanly; the original container and data are retained")
	}
	volume := p.composeProject() + "_" + composePGData
	control, err := upgradeDocker("run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--user", "999:999", "--env", "LC_ALL=C",
		"--mount", "type=volume,source="+volume+",target="+managedPostgresDataDir+",readonly,volume-nocopy",
		"--entrypoint", managedPostgresControl, after.Image, managedPostgresDataDir)
	if err != nil {
		return err
	}
	if !cleanPostgresControl(control) {
		return errors.New("managed PostgreSQL did not report a clean shutdown; the original container and data are retained")
	}
	proof := managedPostgresShutdownProof{
		Format: "drost.sentry.managed-postgresql-stop.v1", Installation: p.Installation,
		ContainerID: after.ID, Image: after.Image, Volume: volume, FinishedAt: after.State.FinishedAt,
		ExitCode: after.State.ExitCode, ControlState: "shut down", ControlSHA256: sha256Hex(control),
	}
	if err := writeFile(filepath.Join(p.Layout().Root, "postgresql-last-shutdown.json"), renderJSON(proof), 0o600, true); err != nil {
		return err
	}
	fmt.Fprintln(out, "managed PostgreSQL exited cleanly and its data was verified shut down")
	return nil
}
