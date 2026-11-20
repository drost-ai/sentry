package localctl

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type captureIdentity struct {
	UID uint32 `json:"uid"`
	GID uint32 `json:"gid"`
}

func (id captureIdentity) String() string {
	return fmt.Sprintf("%d:%d", id.UID, id.GID)
}

type captureAccessTarget struct {
	source string
	volume bool
	subdir string
}

func captureProbeContainer(id captureIdentity) []string {
	return []string{"run", "--rm", "--pull", "never", "--network", "none", "--read-only",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "32",
		"--memory", "64m", "--tmpfs", "/var/lib/postgresql/data:ro,nodev,nosuid,noexec,size=64k",
		"--user", id.String(), "--entrypoint", "/usr/bin/timeout"}
}

func probePostgresIdentity(ctx context.Context, docker storageCommand, imageID string) (captureIdentity, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	reader := captureIdentity{UID: 65534, GID: 65534}
	out, err := docker(ctx, append(captureProbeContainer(reader), imageID, "12s", "/bin/sh", "-ec",
		"id -u postgres; id -g postgres")...)
	if err != nil {
		return captureIdentity{}, errors.New("cannot read the postgres service identity from the pinned image")
	}
	parts := strings.Fields(string(out))
	if len(parts) != 2 {
		return captureIdentity{}, errors.New("invalid postgres image service identity")
	}
	return parseCaptureIdentity(parts[0], parts[1])
}

func parseCaptureIdentity(uid, gid string) (captureIdentity, error) {
	u, errU := strconv.ParseUint(uid, 10, 32)
	g, errG := strconv.ParseUint(gid, 10, 32)
	if errU != nil || errG != nil || u == 0 || g == 0 {
		return captureIdentity{}, errors.New("expected a valid non-root postgres service identity")
	}
	return captureIdentity{UID: uint32(u), GID: uint32(g)}, nil
}

// The root filesystem is read-only. Storage uses its intended writable
// mount mode so the kernel can test write permission for the effective
// service UID/GID. The fixed shell only checks access and never writes.
func probeCaptureIdentityAccess(ctx context.Context, docker storageCommand, imageID string,
	id captureIdentity, targets []captureAccessTarget) error {
	if len(targets) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	args := captureProbeContainer(id)
	var paths []string
	for i, target := range targets {
		dest := fmt.Sprintf("/tmp/sentry-placement-%d", i)
		fields := []string{"type=bind", "source=" + target.source, "target=" + dest}
		if target.volume {
			fields[0] = "type=volume"
			fields = append(fields, "volume-nocopy")
		}
		// Docker parses --mount as CSV. Preserve literal source paths.
		var spec bytes.Buffer
		if err := csv.NewWriter(&spec).WriteAll([][]string{fields}); err != nil {
			return err
		}
		args = append(args, "--mount", strings.TrimSuffix(spec.String(), "\n"))
		paths = append(paths, dest+target.subdir)
	}
	const script = `test "$(id -u):$(id -g)" = "$1"
shift
for path do
	test -d "$path" && test -r "$path" && test -x "$path" && test -w "$path" || exit 1
done`
	args = append(args, imageID, "12s", "/bin/sh", "-ec", script, "capture-access", id.String())
	if _, err := docker(ctx, append(args, paths...)...); err != nil {
		return fmt.Errorf("capture target access denied or unverified for service identity %s", id.String())
	}
	return nil
}

// Reading PID 1 from inside the verified container reports its credentials
// in the same user namespace as the pinned image and mount probes.
func probeStagedPostgresIdentity(ctx context.Context, docker storageCommand, containerID string, expected captureIdentity) (captureIdentity, error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	out, err := docker(ctx, "exec", "--user", expected.String(), containerID, "/usr/bin/timeout", "12s",
		"/bin/cat", "/proc/1/status")
	if err != nil {
		return captureIdentity{}, errors.New("cannot read effective identity of staged PostgreSQL")
	}
	var uid, gid string
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 5 {
			continue
		}
		switch fields[0] {
		case "Uid:":
			uid = fields[2]
		case "Gid:":
			gid = fields[2]
		}
	}
	return parseCaptureIdentity(uid, gid)
}

// probeStagedPostgresPaths asks the live postmaster for its data directory
// over its reviewed private socket. The password is read inside the
// container and neither the argument list nor the probe output contains it.
func probeStagedPostgresPaths(ctx context.Context, docker storageCommand, containerID string) error {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	const script = `set -eu
export PGPASSWORD="$(cat /run/sentry-postgres/owner.pw)"
data="$(psql -Xw -h /var/run/postgresql -U sentry_owner -d sentry -qAt -v ON_ERROR_STOP=1 -c 'SHOW data_directory')"
test "$data" = /var/lib/postgresql/data
wal="$data/pg_wal"
test -d "$wal" && test ! -L "$wal"
test "$(readlink -f "$wal")" = "$wal"
test "$(stat -c %d "$wal")" = "$(stat -c %d "$data")"
printf '%s\n%s\n' "$data" "$wal"`
	raw, err := docker(ctx, "exec", containerID, "/usr/bin/timeout", "12s", "/bin/sh", "-ec", script)
	if err != nil || string(raw) != "/var/lib/postgresql/data\n/var/lib/postgresql/data/pg_wal\n" {
		return errors.New("live PostgreSQL data and WAL paths differ from the reviewed layout")
	}
	return nil
}
