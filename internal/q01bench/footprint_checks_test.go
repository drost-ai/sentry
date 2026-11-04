package q01bench

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/jackc/pgx/v5"
)

func footprintDatabase(t *testing.T) (*pgx.Conn, string) {
	t.Helper()
	db := pgtest.Shared(t).NewDatabase(t)
	c, err := pgx.Connect(context.Background(), db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(context.Background()) })
	_, err = c.Exec(context.Background(), "CREATE SCHEMA footprint; CREATE TABLE footprint.catalog_entries(bucket text,key bytea,value bytea)")
	if err != nil {
		t.Fatal(err)
	}
	return c, "footprint"
}
func TestFootprintIncludesKeyOnlyNamespacesAndNoPayloads(t *testing.T) {
	c, schema := footprintDatabase(t)
	ctx := context.Background()
	_, err := c.Exec(ctx, "INSERT INTO footprint.catalog_entries SELECT 'index_'||i::text,decode('00ff','hex'),''::bytea FROM generate_series(1,51) i; INSERT INTO footprint.catalog_entries VALUES('payload','key','not-for-report')")
	if err != nil {
		t.Fatal(err)
	}
	got, err := readBucketFootprint(ctx, c, schema)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 52 {
		t.Fatalf("omitted small/key-only namespaces: %d", len(got))
	}
	var rows, keys, values int64
	for _, x := range got {
		rows += x.Rows
		keys += x.KeyBytes
		values += x.ValueBytes
	}
	if rows != 52 || keys != 105 || values != 14 {
		t.Fatalf("rows%d keys%d values%d", rows, keys, values)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "not-for-report") {
		t.Fatal("payload exported")
	}
}
func TestFootprintRejectsPartialOrOverBudgetResults(t *testing.T) {
	c, schema := footprintDatabase(t)
	ctx := context.Background()
	// The first group is valid. A later malformed result must discard it too.
	if _, err := c.Exec(ctx, "INSERT INTO footprint.catalog_entries VALUES('a','key','value'),('z','key',NULL)"); err != nil {
		t.Fatal(err)
	}
	if got, err := readBucketFootprint(ctx, c, schema); err == nil || got != nil {
		t.Fatalf("partial report accepted: %+v %v", got, err)
	}
	if _, err := c.Exec(ctx, "DELETE FROM footprint.catalog_entries; INSERT INTO footprint.catalog_entries SELECT 'b'||i::text,'key','value' FROM generate_series(1,513)i"); err != nil {
		t.Fatal(err)
	}
	if got, err := readBucketFootprint(ctx, c, schema); err == nil || got != nil {
		t.Fatal("over-budget report accepted")
	}
	expired, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	if got, err := readBucketFootprint(expired, c, schema); err == nil || got != nil {
		t.Fatal("expired read reported a footprint")
	}
}
