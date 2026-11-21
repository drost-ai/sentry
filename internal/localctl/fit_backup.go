package localctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// The scoped release qualifies the default PGDATA temp backing. Probe
// only the already witnessed owned database container, from a fresh login
// as the ordinary runtime role, without changing role defaults.
const captureBackupSourceCheck = `set -eu
base=/var/lib/postgresql/data/base
tmp="$base/pgsql_tmp"
on_data_device() {
  [ -d "$1" ] && [ ! -L "$1" ] &&
    [ "$(stat -c '%d:%m' "$1")" = "$(stat -c '%d:%m' /var/lib/postgresql/data)" ]
}
on_data_device "$base"
if [ -e "$tmp" ] || [ -L "$tmp" ]; then
  on_data_device "$tmp"
fi
PGPASSWORD="$(cat /run/sentry-postgres/runtime.pw)" exec psql -X -A -t -v ON_ERROR_STOP=1 \
  -h /var/run/postgresql -U "$1" -d sentry -c "
SELECT pg_catalog.pg_size_bytes(current_setting('temp_file_limit')),
       current_setting('temp_tablespaces') = '',
       t.spcname = 'pg_default',
       NOT pg_catalog.has_parameter_privilege('temp_file_limit', 'SET')
  FROM pg_catalog.pg_database d
  JOIN pg_catalog.pg_tablespace t ON t.oid = d.dattablespace
 WHERE d.datname = current_database()"`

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
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := f.probe.docker(ctx, "exec", postgresID, "sh", "-ec", captureBackupSourceCheck,
		"verify-fitted-backup-source", f.active.postgres().RuntimeRole)
	want := fmt.Sprintf("%d|t|t|t", uint64(pgprofile.MaterializedBackupMaxTempBytes))
	if err != nil || strings.TrimSpace(string(raw)) != want {
		return errors.New("effective runtime PostgreSQL scratch cap, authority or backing differs from the materialized backup fit")
	}
	return nil
}
