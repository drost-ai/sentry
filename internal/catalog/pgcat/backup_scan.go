package pgcat

import (
	"bytes"
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/pgprofile"
)

const (
	backupScanMinRows      = 16 << 10
	backupScanResourceCaps = `SELECT
		pg_catalog.set_config('work_mem', LEAST(pg_catalog.pg_size_bytes(current_setting('work_mem'))/1024, 65536)::text, true),
		pg_catalog.set_config('max_parallel_workers_per_gather', LEAST(current_setting('max_parallel_workers_per_gather')::integer, $1::integer)::text, true)`
)

// ScanBackup copies a whole bucket in the pinned, read-only source view.
// Its consumer writes only to the private backup destination. Unlike Scan,
// its consumer cannot query the source while the row stream owns the
// connection. The callback must consume the entire bucket or abort backup.
func (t *ptx) ScanBackup(bucket string, fn func(key, value []byte) error) error {
	_, _, group := catalog.ParseGroupBucket(bucket)
	if !t.b.materializedBackupScan || t.writable || group || bucket == catalog.GroupRegistryBucket {
		return t.Scan(bucket, catalog.ScanOptions{}, fn)
	}
	var large bool
	table := t.b.quoted + ".catalog_entries"
	if err := t.tx.QueryRow(t.ctx, "SELECT EXISTS (SELECT 1 FROM "+table+" WHERE bucket=$1 LIMIT 1 OFFSET $2)",
		bucket, backupScanMinRows-1).Scan(&large); err != nil {
		return t.failed("backup scan threshold", err)
	}
	if !large {
		return t.Scan(bucket, catalog.ScanOptions{}, fn)
	}
	// A managed installation or database operator controls this policy. The
	// runtime role only reads the effective limit.
	var capBytes int64
	if err := t.tx.QueryRow(t.ctx, `SELECT pg_catalog.pg_size_bytes(current_setting('temp_file_limit'))`).Scan(&capBytes); err != nil {
		return t.failed("backup scratch limit", err)
	}
	if capBytes < 0 || capBytes > pgprofile.MaterializedBackupMaxTempBytes {
		return errors.New("postgresql catalog: materialized backup requires an effective temp_file_limit of at most 3072MB")
	}
	return t.scanMaterializedBackup(table, bucket, fn)
}

func materializedBackupQuery(table string) string {
	// Both bytea concatenations with an empty bytea are identities. The
	// expression order lets the planner consider unordered access and makes
	// the spilled sort carry expanded values instead of out-of-line
	// references read individually in key order.
	return "SELECT (key || ''::bytea) AS export_key, (value || ''::bytea) AS expanded FROM " + table +
		" WHERE bucket=$1 ORDER BY export_key, expanded"
}

func (t *ptx) scanMaterializedBackup(table, bucket string, fn func(key, value []byte) error) (err error) {
	if _, err := t.tx.Exec(t.ctx, "SAVEPOINT sentry_backup_scan"); err != nil {
		return t.failed("backup scan settings scope", err)
	}
	defer func() {
		// Roll back the local resource settings after a successful copy as
		// well. A canceled stream may already have closed its connection.
		_, restoreErr := t.tx.Exec(t.ctx, "ROLLBACK TO SAVEPOINT sentry_backup_scan; RELEASE SAVEPOINT sentry_backup_scan")
		if err == nil && restoreErr != nil {
			err = t.failed("restore backup scan settings", restoreErr)
		}
	}()
	if _, err := t.tx.Exec(t.ctx, backupScanResourceCaps, pgprofile.MaterializedBackupMaxParallelWorkers); err != nil {
		return t.failed("backup scan resource limits", err)
	}
	queryCtx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	// Describe/exec plans this exact bucket without a cached generic plan
	// and uses binary results for bytea keys and values.
	rows, e := t.tx.Query(queryCtx, materializedBackupQuery(table), pgx.QueryExecModeDescribeExec, bucket)
	if e != nil {
		return t.failed("materialized backup scan", e)
	}
	drained := false
	defer func() {
		if !drained {
			// An abandoned pgx result normally drains the entire result.
			// Interrupt it before Close on destination failure or panic.
			cancel()
		}
		rows.Close()
	}()
	var last []byte
	first := true
	for rows.Next() {
		var key, value []byte
		if err := rows.Scan(&key, &value); err != nil {
			return t.failed("decode materialized backup row", err)
		}
		if !first && bytes.Compare(last, key) >= 0 {
			return errors.New("postgresql catalog: unordered materialized backup rows")
		}
		first = false
		last = append(last[:0], key...)
		if value == nil {
			value = []byte{}
		}
		if err := fn(key, value); err != nil {
			return err
		}
	}
	drained = true
	if err := t.ctx.Err(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return t.failed("materialized backup scan", err)
	}
	return nil
}
