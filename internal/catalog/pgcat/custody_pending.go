package pgcat

import "github.com/drost-ai/sentry/internal/catalog"

// OrdinaryCustodyPendingHead returns the capped count and smallest bytea key
// of the ordinary table only. Store establishes logical namespace eligibility.
func (t *ptx) OrdinaryCustodyPendingHead(limit int) (int, []byte, error) {
	if t.writable {
		return 0, nil, catalog.ErrReadOnly
	}
	entries := t.b.quoted + ".catalog_entries"
	query := `SELECT
		(SELECT count(*) FROM (SELECT key FROM ` + entries + ` WHERE bucket = 'custody_pending' ORDER BY key LIMIT $1) bounded),
		(SELECT key FROM ` + entries + ` WHERE bucket = 'custody_pending' ORDER BY key LIMIT 1)`
	var count int
	var first []byte
	if err := t.tx.QueryRow(t.ctx, query, int64(max(1, limit))).Scan(&count, &first); err != nil {
		return 0, nil, t.failed("scan", err)
	}
	return count, first, nil
}
