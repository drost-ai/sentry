package q01bench

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Metadata-only physical sizing: no payload or full-journal scan before T0.
// Retired/native-orphan units are excluded even if not physically collected.
func (b *bench) agedPhysicalBytes() (int64, error) {
	c, err := b.pgConn(b.env.PG.OwnerDSN)
	if err != nil {
		return 0, err
	}
	defer c.Close(context.Background())
	return readAgedPhysicalBytes(c, b.schema)
}
func readAgedPhysicalBytes(c *pgx.Conn, schema string) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	q := `WITH RECURSIVE roots(oid) AS (
 SELECT to_regclass(format('%I.catalog_entries',$1::text))::oid
 UNION SELECT to_regclass(format('%I.%I',$1::text,'group_data_'||slot::text))::oid FROM ` + pgx.Identifier{schema, "catalog_groups"}.Sanitize() + ` WHERE NOT retired),
 relations(oid) AS (SELECT oid FROM roots UNION SELECT i.inhrelid FROM pg_inherits i JOIN relations r ON i.inhparent=r.oid)
 SELECT count(*),coalesce(sum(pg_total_relation_size(c.oid)),0)::bigint FROM relations r JOIN pg_class c ON c.oid=r.oid WHERE c.relkind='r'`
	var count, bytes int64
	if err := c.QueryRow(ctx, q, schema).Scan(&count, &bytes); err != nil {
		return 0, err
	}
	if count == 0 {
		return 0, fmt.Errorf("no owned live data relations in aged footprint")
	}
	return bytes, nil
}
func agedLogicalBytes(stats map[string]any) (int64, error) {
	if stats["rows_by_bucket_complete"] != true {
		return 0, fmt.Errorf("incomplete logical catalog footprint")
	}
	rows, ok := stats["rows_by_bucket"].([]bucketFootprint)
	if !ok {
		return 0, fmt.Errorf("missing typed logical footprint")
	}
	var n int64
	for _, row := range rows {
		if strings.HasPrefix(row.Bucket, "grouped_retired/") || strings.HasPrefix(row.Bucket, "grouped_orphan/") || strings.HasPrefix(row.Bucket, "@native/") {
			continue
		}
		if row.KeyBytes < 0 || row.ValueBytes < 0 {
			return 0, fmt.Errorf("negative logical footprint")
		}
		n += row.KeyBytes + row.ValueBytes
	}
	return n, nil
}
