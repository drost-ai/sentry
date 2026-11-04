package q01bench

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/jackc/pgx/v5"
)

const maxFootprintBuckets = 512

type bucketFootprint struct {
	Bucket           string `json:"bucket"`
	Rows             int64  `json:"rows"`
	KeyBytes         int64  `json:"key_bytes"`
	ValueBytes       int64  `json:"value_bytes"`
	StoredValueBytes int64  `json:"stored_value_bytes"`
	ValuesOver2000   int64  `json:"values_over_2000"`
}

// readBucketFootprint is a complete, bounded aggregate snapshot. Key-only
// buckets count too. An incomplete/error result is never reported as a
// complete inventory. Only namespace names and counts/lengths leave PostgreSQL.
// This full scan runs after a case's drain, not in its measured interval.
func readBucketFootprint(ctx context.Context, conn *pgx.Conn, schema string) ([]bucketFootprint, error) {
	rows, err := conn.Query(ctx, "SELECT bucket,count(*),sum(length(key)),sum(length(value)),sum(pg_column_size(value)),count(*) FILTER (WHERE pg_column_size(value)>2000) FROM "+pgx.Identifier{schema, "catalog_entries"}.Sanitize()+" GROUP BY bucket ORDER BY bucket LIMIT "+strconv.Itoa(maxFootprintBuckets+1))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []bucketFootprint{}
	for rows.Next() {
		if len(out) == maxFootprintBuckets {
			return nil, fmt.Errorf("catalog has more than %d namespaces; footprint is incomplete", maxFootprintBuckets)
		}
		var x bucketFootprint
		if err := rows.Scan(&x.Bucket, &x.Rows, &x.KeyBytes, &x.ValueBytes, &x.StoredValueBytes, &x.ValuesOver2000); err != nil {
			return nil, err
		}
		if len(x.Bucket) > 128 {
			return nil, errors.New("catalog namespace exceeds footprint name bound")
		}
		out = append(out, x)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
