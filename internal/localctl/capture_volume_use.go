package localctl

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
)

type capturePostgresImage struct {
	id          string
	user        string
	entrypoint  []string
	environment []string
	identity    captureIdentity
}

type captureVolumeUser struct {
	ID     string
	Image  string
	Config struct {
		User                 string
		Cmd, Entrypoint, Env []string
		Labels               map[string]string
	}
	HostConfig struct {
		CgroupParent, PidMode, UsernsMode, NetworkMode string
		CapAdd, GroupAdd                               []string
		Privileged, ReadonlyRootfs                     bool
	}
	State struct {
		Running, Paused, Restarting bool
		Status                      string
		Pid, ExitCode               int
	}
	Mounts []struct {
		Type, Name, Source, Destination string
		RW                              bool
	}
}

// The check is made before access probes and again immediately before the
// receipt is returned. A later writer must run the same recheck before
// opening its catalog. A label or volume name alone never grants an exception.
func checkCaptureVolumeUsers(ctx context.Context, probe captureProbe, project string, plan CapturePlan,
	image capturePostgresImage, volumes map[string]captureVolume) (string, error) {
	data, err := probe.docker(ctx, "ps", "-q", "--no-trunc")
	if err != nil {
		return "", errors.New("cannot enumerate live users of reviewed PostgreSQL volumes")
	}
	ids := strings.Fields(string(data))
	if len(ids) == 0 {
		if probe.stagedPostgresID != "" {
			return "", errors.New("checkpointed staged postgres is not running")
		}
		return "", nil
	}
	wanted := map[string]bool{}
	for _, id := range ids {
		if wanted[id] || !captureDigest(id) {
			return "", errors.New("invalid live Docker container inventory")
		}
		wanted[id] = true
	}
	raw, err := probe.docker(ctx, append([]string{"inspect", "--type", "container"}, ids...)...)
	var rows []captureVolumeUser
	if err != nil || json.Unmarshal(raw, &rows) != nil || len(rows) != len(ids) {
		return "", errors.New("cannot inspect live users of reviewed PostgreSQL volumes")
	}
	verified := ""
	for _, row := range rows {
		if !wanted[row.ID] {
			return "", errors.New("Docker inspection differs from the live container inventory")
		}
		delete(wanted, row.ID)
		using := false
		for _, mount := range row.Mounts {
			for _, volume := range volumes {
				if mount.Name == volume.Name || capturePathsOverlap(mount.Source, volume.Mountpoint) {
					using = true
				}
			}
		}
		if !using {
			continue
		}
		if row.ID == probe.stagedPlatformID && verifiedCapturePlatformSocket(row, volumes) {
			continue
		}
		if row.ID != probe.stagedPostgresID ||
			!verifiedStagedPostgres(ctx, probe, project, plan, image, volumes, row) {
			return "", errors.New("a live container uses a reviewed PostgreSQL volume without a verified staged identity")
		}
		verified = row.ID
	}
	if verified != probe.stagedPostgresID {
		return "", errors.New("checkpointed staged postgres does not hold the reviewed volumes")
	}
	return verified, nil
}

// The caller has already verified the platform against the pinned runtime
// manifest. Its only access to the PostgreSQL volumes is the private socket.
func verifiedCapturePlatformSocket(row captureVolumeUser, volumes map[string]captureVolume) bool {
	count := 0
	for _, mount := range row.Mounts {
		for _, volume := range volumes {
			if mount.Name != volume.Name && !capturePathsOverlap(mount.Source, volume.Mountpoint) {
				continue
			}
			if !strings.HasSuffix(volume.Name, "_"+composePGSocket) || mount.Type != "volume" ||
				mount.Name != volume.Name || mount.Source != volume.Mountpoint || mount.Destination != "/run/postgresql" || !mount.RW {
				return false
			}
			count++
		}
	}
	return count == 1
}

func capturePathsOverlap(path, other string) bool {
	if !filepath.IsAbs(path) || !filepath.IsAbs(other) {
		return false
	}
	path, other = filepath.Clean(path), filepath.Clean(other)
	return path == other || strings.HasPrefix(path, strings.TrimSuffix(other, "/")+"/") ||
		strings.HasPrefix(other, strings.TrimSuffix(path, "/")+"/")
}

func verifiedStagedPostgres(ctx context.Context, probe captureProbe, project string, plan CapturePlan, image capturePostgresImage,
	volumes map[string]captureVolume, row captureVolumeUser) bool {
	if !row.State.Running || row.State.Paused || row.State.Restarting || row.State.Status != "running" ||
		!matchesCapturePostgresSpec(project, plan, image, volumes, row) ||
		probe.processInSlice == nil || probe.processInSlice(row.State.Pid, probe.stagedSlicePath) != nil {
		return false
	}
	id, err := probeStagedPostgresIdentity(ctx, probe.docker, row.ID, image.identity)
	return err == nil && id == image.identity && probeStagedPostgresPaths(ctx, probe.docker, row.ID) == nil
}

func matchesCapturePostgresSpec(project string, plan CapturePlan, image capturePostgresImage,
	volumes map[string]captureVolume, row captureVolumeUser) bool {
	labels := row.Config.Labels
	if row.Image != image.id || row.Config.User != image.user ||
		!slices.Equal(row.Config.Cmd, plan.Postgres.Command) ||
		!slices.Equal(row.Config.Entrypoint, image.entrypoint) ||
		row.HostConfig.CgroupParent != plan.Slice || row.HostConfig.Privileged || row.HostConfig.UsernsMode != "" ||
		(row.HostConfig.PidMode != "" && row.HostConfig.PidMode != "private") ||
		len(row.HostConfig.CapAdd) != 0 || len(row.HostConfig.GroupAdd) != 0 ||
		labels["ai.drost.sentry.installation"] != plan.Installation ||
		labels["ai.drost.sentry.component"] != "postgres" ||
		labels["com.docker.compose.project"] != project || labels["com.docker.compose.service"] != "postgres" ||
		len(row.Mounts) != len(plan.Postgres.Mounts) {
		return false
	}
	if !matchesCapturePostgresEnv(image.environment, plan.Postgres.Environment, row.Config.Env) {
		return false
	}
	mounts := map[string]capturePostgresMount{}
	for _, planned := range plan.Postgres.Mounts {
		mounts[planned.Destination] = planned
	}
	for _, actual := range row.Mounts {
		want, ok := mounts[actual.Destination]
		if !ok || actual.Type != want.Type || actual.RW != want.RW {
			return false
		}
		if want.Type == "volume" {
			volume, known := volumes[want.Source]
			if !known || actual.Name != volume.Name || actual.Source != volume.Mountpoint {
				return false
			}
		} else if actual.Source != want.Source {
			return false
		}
		delete(mounts, actual.Destination)
	}
	return len(mounts) == 0
}

func matchesCapturePostgresEnv(image []string, planned map[string]string, actual []string) bool {
	want := map[string]string{}
	for _, value := range image {
		key, text, ok := strings.Cut(value, "=")
		if !ok {
			return false
		}
		want[key] = text
	}
	for key, text := range planned {
		want[key] = text
	}
	for _, value := range actual {
		key, text, ok := strings.Cut(value, "=")
		expected, present := want[key]
		if !ok || !present || text != expected {
			return false
		}
		delete(want, key)
	}
	return len(want) == 0
}
