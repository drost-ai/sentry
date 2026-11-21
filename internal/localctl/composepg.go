package localctl

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/pgprofile"
)

// Compose-managed PostgreSQL (E03 SC-13). In a Compose profile the catalog
// can be a PostgreSQL 17 service of the same project: the image is pinned
// by digest (docs/dependencies.md), its data and its Unix socket live in
// the project's named volumes (kept by stop), no port is published, and
// both roles authenticate with scram passwords that apply generates into
// owner-only files. The platform container reaches it only through the
// shared socket as the runtime role; the schema is migrated by a one-off
// catalog-migrate service that alone holds the owner's credentials.

const composePostgresImage = "postgres:17.11-bookworm@sha256:858bb5e98eed02eb8cafbcdc007f9a65d1b613972028944a8ec2133ccaf80d27"

const (
	composePGOwner    = "sentry_owner"
	composePGDatabase = "sentry"
	composePGData     = "pgdata"
	composePGSocket   = "pgsocket"
)

func (p *Profile) composePostgres() bool {
	pg := p.postgres()
	return pg != nil && pg.Compose
}

func (l Layout) postgresSecrets() string { return filepath.Join(l.Root, "secrets", "postgres") }

// preparePostgres creates the passwords, connection strings and the
// runtime-role init script once; existing ones are kept.
func (p *Profile) preparePostgres(created func(kind, path string)) error {
	if !p.composePostgres() {
		return nil
	}
	pg, l := p.postgres(), p.Layout()
	if err := os.MkdirAll(l.postgresSecrets(), 0o700); err != nil {
		return err
	}
	secret := func(path string, make func() (string, error)) (string, error) {
		if data, err := os.ReadFile(path); err == nil {
			return strings.TrimSpace(string(data)), nil
		}
		v, err := make()
		if err != nil {
			return "", err
		}
		if err := writeFile(path, []byte(v+"\n"), 0o600, false); err != nil {
			return "", err
		}
		created("secret", path)
		return v, nil
	}
	random := func() (string, error) {
		var b [24]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		return hex.EncodeToString(b[:]), nil
	}
	owner, err := secret(filepath.Join(l.postgresSecrets(), "owner.pw"), random)
	if err != nil {
		return err
	}
	runtime, err := secret(filepath.Join(l.postgresSecrets(), "runtime.pw"), random)
	if err != nil {
		return err
	}
	dsn := func(user, pw string) func() (string, error) {
		return func() (string, error) {
			return fmt.Sprintf("host=/run/postgresql dbname=%s user=%s password=%s", composePGDatabase, user, pw), nil
		}
	}
	if _, err := secret(filepath.Join(l.postgresSecrets(), "owner.dsn"), dsn(composePGOwner, owner)); err != nil {
		return err
	}
	if _, err := secret(filepath.Join(l.SecretsPlatform, "pg-runtime.dsn"), dsn(pg.RuntimeRole, runtime)); err != nil {
		return err
	}
	return nil
}

// composePostgresServices returns the postgres and catalog-migrate
// services and the named volumes they use.
func (p *Profile) composePostgresServices(base composeService, mount func(host, container, mode string) string) (map[string]composeService, map[string]any) {
	l, pg := p.Layout(), p.postgres()
	// Validated with the profile; an unknown name never reaches here.
	resourceArgs, _ := pgprofile.Args(pg.ResourceProfile)
	db := composeService{
		Image:           composePostgresImage,
		StopGracePeriod: managedPostgresStopGrace.String(),
		StopSignal:      "SIGINT",
		SecurityOpt:     []string{"no-new-privileges:true"},
		Networks:        []string{composeNetwork},
		Environment: map[string]string{
			"POSTGRES_USER": composePGOwner, "POSTGRES_DB": composePGDatabase, "POSTGRES_PASSWORD_FILE": "/run/sentry-postgres/owner.pw",
			// Every connection, also over the socket, needs a password.
			"POSTGRES_INITDB_ARGS": "--auth-local=scram-sha-256 --auth-host=scram-sha-256",
		},
		Command: append([]string{"postgres", "-c", "listen_addresses="}, resourceArgs...),
		Volumes: []string{
			composePGData + ":/var/lib/postgresql/data",
			composePGSocket + ":/var/run/postgresql",
			mount(filepath.Join(l.postgresSecrets(), "owner.pw"), "/run/sentry-postgres/owner.pw", "ro"),
			mount(filepath.Join(l.postgresSecrets(), "runtime.pw"), "/run/sentry-postgres/runtime.pw", "ro"),
		},
	}
	migrate := base
	migrate.Profiles = []string{"migrate"}
	migrate.Command = []string{"/sentry/sentry-platform", "migrate-catalog", "-config", "/state/config/platform.json",
		"-owner-dsn-file", "/run/sentry-postgres/owner.dsn", "-runtime-role", pg.RuntimeRole}
	migrate.Volumes = []string{
		mount(filepath.Join(l.Config, "platform.json"), "/state/config/platform.json", "ro"),
		mount(filepath.Join(l.postgresSecrets(), "owner.dsn"), "/run/sentry-postgres/owner.dsn", "ro"),
		mount(filepath.Join(l.SecretsPlatform, "pg-runtime.dsn"), "/state/secrets/platform/pg-runtime.dsn", "ro"),
		composePGSocket + ":/run/postgresql",
	}
	migrate.DependsOn = []string{"postgres"}
	preflight := base
	preflight.Profiles = []string{"migrate"}
	preflight.Command = []string{"/sentry/sentry-platform", "preflight-archive", "-config", "/state/config/platform.json"}
	preflight.DependsOn = nil
	preflight.Volumes = []string{mount(filepath.Join(l.Config, "platform.json"), "/state/config/platform.json", "ro"), mount(l.SecretsPlatform, "/state/secrets/platform", "ro")}
	if p.Archive != nil && p.Archive.Adapter == "local" {
		preflight.Volumes = append(preflight.Volumes, mount(filepath.Join(l.Root, "platform-archive"), "/state/platform-archive", ""))
	}
	return map[string]composeService{"postgres": db, "catalog-migrate": migrate, "catalog-preflight": preflight}, map[string]any{composePGData: struct{}{}, composePGSocket: struct{}{}}
}

// ensureRuntimeRole creates the runtime role if the database lacks it (a
// new data volume, or one initialized before the role was created), as
// the owner over the private socket. The role name is validated
// ([a-z][a-z0-9_]*); passwords are read inside the container from the
// mounted files and never pass through drostctl's arguments or output.
const ensureRuntimeRole = `set -eu
export PGPASSWORD="$(cat /run/sentry-postgres/owner.pw)"
q() { psql -X -h /var/run/postgresql -U sentry_owner -d sentry -v ON_ERROR_STOP=1 "$@"; }
if [ -z "$(q -tAc "SELECT 1 FROM pg_roles WHERE rolname = '$1'")" ]; then
  q -v pw="$(cat /run/sentry-postgres/runtime.pw)" -v role="$1" <<'EOSQL'
CREATE ROLE :"role" LOGIN PASSWORD :'pw';
EOSQL
  echo "created role $1"
fi

if [ -n "${2:-}" ]; then
  limit="$2"
  current_limit() {
    PGPASSWORD="$(cat /run/sentry-postgres/runtime.pw)" psql -X -h /var/run/postgresql -U "$1" -d sentry -v ON_ERROR_STOP=1 -Atc \
      "SELECT CASE WHEN bytes < 0 THEN -1 ELSE bytes / 1024 END FROM pg_catalog.pg_size_bytes(current_setting('temp_file_limit')) AS limit_value(bytes)"
  }
  current="$(current_limit "$1")"
  if [ "$current" -lt 0 ] || [ "$current" -gt "$limit" ]; then
    q -v role="$1" -v cap="$limit" <<'EOSQL'
ALTER ROLE :"role" IN DATABASE sentry SET temp_file_limit TO :'cap';
EOSQL
  fi
  verified="$(current_limit "$1")"
  if ! [ "$verified" -ge 0 ] || ! [ "$verified" -le "$limit" ]; then
    echo "managed PostgreSQL runtime backup scratch limit could not be verified" >&2
    exit 1
  fi
fi`

// The pinned image first runs a temporary socket-only server while PID 1
// remains its entrypoint shell. pg_isready alone admits that server just
// before it shuts down. Wait for the entrypoint's final exec into postgres.
// With Docker init enabled, its first child is that same main process;
// adopted temporary-server children must not make it ready early.
const composePostgresReady = `set -eu
case "$(cat /proc/1/comm)" in
  postgres) ;;
  docker-init|tini)
    set -- $(cat /proc/1/task/1/children)
    test "$#" -gt 0
    case "$1" in ''|*[!0-9]*) exit 1;; esac
    test "$(cat /proc/"$1"/comm)" = postgres
    ;;
  *) exit 1;;
esac
exec pg_isready -h /var/run/postgresql -U sentry_owner -d sentry`

// composePostgresStart starts the database, waits until it accepts the
// owner, ensures the runtime role and migrates the schema (idempotent)
// before the platform starts.
func composePostgresPrepare(p *Profile, out io.Writer) (string, error) {
	if !p.composePostgres() {
		return composeFile(p), nil
	}
	if err := prepareComposeDatabase(p, out); err != nil {
		return "", err
	}
	// The migration runs from the project's own image: build it first
	// (a customer installation runs the verified release image instead).
	imageID := ""
	if !p.customer() {
		var err error
		imageID, err = p.composeBuiltRuntime(out)
		if err != nil {
			return "", err
		}
	}
	pinned, err := p.prepareComposeUpgradeImage(imageID, out)
	if err != nil {
		return "", err
	}
	if !p.customer() {
		return p.pinComposeRuntimeInputs(pinned)
	}
	return pinned, nil
}

// prepareComposeDatabase brings up the existing or fresh owned database and
// establishes its dedicated runtime login before the application uses it.
func prepareComposeDatabase(p *Profile, out io.Writer) error {
	if err := composeRun(p, out, "up", "-d", "--no-recreate", "postgres"); err != nil {
		return err
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		cmd := exec.Command("docker", "compose", "--project-name", p.composeProject(), "-f", composeFile(p), "--env-file", os.DevNull,
			"exec", "-T", "postgres", "sh", "-c", composePostgresReady)
		cmd.Env = composeEnviron(os.Environ())
		if cmd.Run() == nil {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("the compose PostgreSQL service did not become ready")
		}
		time.Sleep(500 * time.Millisecond)
	}
	roleArgs := []string{"exec", "-T", "postgres", "sh", "-c", ensureRuntimeRole, "ensure-runtime-role", p.postgres().RuntimeRole}
	if p.postgres().BackupSourceScan == pgprofile.MaterializedBackupV1 {
		roleArgs = append(roleArgs, strconv.Itoa(pgprofile.MaterializedBackupMaxTempKiB))
	}
	if err := composeRun(p, out, roleArgs...); err != nil {
		return fmt.Errorf("ensuring the runtime role: %w", err)
	}
	return nil
}
