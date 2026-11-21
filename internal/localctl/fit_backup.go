package localctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/pgprofile"
)

type sizingFitBackupMode string

const ordinaryFitBackupMode = "ordinary-keyset"

var errUnmeasuredFitBackup = errors.New("backup source scan differs from the qualified posture")

// An absent field denotes the legacy ordinary scan. An explicit field
// must name a known posture, so null, empty and other modes are refused.
func (mode *sizingFitBackupMode) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw != ordinaryFitBackupMode && raw != pgprofile.MaterializedBackupV1 {
		return errors.New("unknown sizing backup source scan")
	}
	*mode = sizingFitBackupMode(raw)
	return nil
}

func (mode sizingFitBackupMode) matches(profile string) bool {
	switch mode {
	case "", ordinaryFitBackupMode:
		return profile == ""
	case pgprofile.MaterializedBackupV1:
		return profile == pgprofile.MaterializedBackupV1
	default:
		return false
	}
}

func (fit sizingFitCalibration) backupTempReserve() (uint64, error) {
	switch fit.BackupSourceScan {
	case "", ordinaryFitBackupMode:
		if fit.PostgresBackupTempFileLimitBytes != 0 {
			return 0, errors.New("ordinary backup fit cannot declare materialized PostgreSQL scratch")
		}
		return 0, nil
	case pgprofile.MaterializedBackupV1:
		fitProof, holdoutProof := fit.Fit.BackupSourceEvidenceSHA256, fit.Holdout.BackupSourceEvidenceSHA256
		if fit.PostgresBackupTempFileLimitBytes != pgprofile.MaterializedBackupMaxTempBytes ||
			!captureDigest(fitProof) || !captureDigest(holdoutProof) || fitProof == holdoutProof {
			return 0, errors.New("materialized backup fit requires the measured PostgreSQL cap and independent source evidence on both arms")
		}
		return pgprofile.MaterializedBackupTempReserveBytes, nil
	default:
		return 0, errors.New("unknown sizing backup source scan")
	}
}

// Check the same filesystem and project quota domain that placement
// reserves for PGDATA. A quota-enabled mount must expose the project
// limit through statfs on PGDATA. An absent child can only inherit the
// reviewed domain from the already checked parent.
const captureBackupProjectProbe = `set -efu
data="$1"
require_base="$2"
backing="$(stat -c '%d:%m' "$data")"
mountpoint="$(stat -c %m "$data")"
mount_options="$(awk -v m="$mountpoint" '$5 == m { print $NF; matches++ } END { if (matches != 1) exit 1 }' /proc/self/mountinfo)"
project() {
  [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%d:%m' "$1")" = "$backing" ] || return 1
  attributes="$(lsattr -pd -- "$1")" || return 1
  read -r id flags pathname <<VALUES
$attributes
VALUES
  [ "$pathname" = "$1" ] || return 1
  case "$id" in ''|*[!0-9]*) return 1 ;; esac
  case "$flags" in *P*) inherit=1 ;; *) inherit=0 ;; esac
  printf '%s:%s\n' "$id" "$inherit"
}
expected="$(project "$data")"
case "$expected" in
  *:1) ;;
  0:0) case ",$mount_options," in *,prjquota,*|*,pquota,*) exit 1 ;; esac ;;
  *) exit 1 ;;
esac
base="$data/base"
temp="$base/pgsql_tmp"
if [ -e "$base" ] || [ -L "$base" ]; then
  [ "$(project "$base")" = "$expected" ]
  if [ -e "$temp" ] || [ -L "$temp" ]; then
    [ "$(project "$temp")" = "$expected" ]
  fi
else
  [ "$require_base" = 0 ]
fi
printf '%s\n' "$expected"
`

// The role recheck has no effect on role defaults. It uses a fresh ordinary
// role login in the already witnessed owned database.
const captureBackupSourceCheck = captureBackupProjectProbe + `
PGPASSWORD="$(cat /run/sentry-postgres/runtime.pw)" exec psql -X -A -t -v ON_ERROR_STOP=1 \
  -h /var/run/postgresql -U "$3" -d sentry -c "
SELECT pg_catalog.pg_size_bytes(current_setting('temp_file_limit')),
       current_setting('temp_tablespaces') = '',
       t.spcname = 'pg_default',
       NOT pg_catalog.has_parameter_privilege('temp_file_limit', 'SET')
  FROM pg_catalog.pg_database d
  JOIN pg_catalog.pg_tablespace t ON t.oid = d.dattablespace
 WHERE d.datname = current_database()"`

const capturePGData = "/var/lib/postgresql/data"

func validCaptureBackupProject(v string) bool {
	id, inherited, ok := strings.Cut(v, ":")
	number, err := strconv.ParseUint(id, 10, 32)
	return ok && err == nil && strconv.FormatUint(number, 10) == id &&
		(inherited == "1" || number == 0 && inherited == "0")
}

func probeCaptureBackupProject(ctx context.Context, docker storageCommand, image capturePostgresImage, volume string) (string, error) {
	raw, err := docker(ctx, "run", "--rm", "--network", "none", "--pull", "never", "--read-only",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--user", fmt.Sprintf("%d:%d", image.identity.UID, image.identity.GID),
		"--mount", "type=volume,source="+volume+",target="+capturePGData+",readonly,volume-nocopy",
		"--entrypoint", "/bin/sh", image.id, "-ec", captureBackupProjectProbe, "verify-backup-project", capturePGData, "0")
	project := strings.TrimSpace(string(raw))
	if err != nil || !validCaptureBackupProject(project) {
		return "", errors.New("PostgreSQL backup scratch must share PGDATA's quota domain and inheritance")
	}
	return project, nil
}

func (f *captureComposeEffects) verifyFittedBackupSource(ctx context.Context, postgresID string) error {
	switch f.review.Plan.BackupSourceScan {
	case "":
		return nil
	case pgprofile.MaterializedBackupV1:
		if !captureDigest(postgresID) {
			return errors.New("materialized backup requires the reviewed PostgreSQL container")
		}
	default:
		return errUnmeasuredFitBackup
	}
	project := f.review.Placement.Binding.PostgresBackupProject
	if !validCaptureBackupProject(project) {
		return errors.New("materialized backup requires reviewed PostgreSQL quota-domain evidence")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := f.probe.docker(ctx, "exec", postgresID, "sh", "-ec", captureBackupSourceCheck,
		"verify-fitted-backup-source", capturePGData, "1", f.active.postgres().RuntimeRole)
	want := fmt.Sprintf("%s\n%d|t|t|t", project, uint64(pgprofile.MaterializedBackupMaxTempBytes))
	if err != nil || strings.TrimSpace(string(raw)) != want {
		return errors.New("effective runtime PostgreSQL scratch cap, authority or backing differs from the materialized backup fit")
	}
	return nil
}
