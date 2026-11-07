package q01bench

import (
	"context"
	"testing"
	"time"
)

func agedTestEnvironment(t *testing.T) {
	t.Helper()
	for _, key := range []string{"SENTRY_Q01_CGROUP_DIAG", "SENTRY_Q01_DATASET_GIB", "SENTRY_Q01_ACCOUNT_POLL_MS", "SENTRY_Q01_DELIVERY_TRACE", "SENTRY_Q01_BUCKET_AUDIT", "SENTRY_Q01_SHARED_PAYLOADS", "SENTRY_Q01_TIMELINE_SECONDS", "SENTRY_Q01_POST_READ", "SENTRY_Q01_DRAIN", "SENTRY_Q01_HTTP_MODE", "SENTRY_Q01_HTTP_BYTES", "SENTRY_Q01_HTTP_RPS", "SENTRY_Q01_SENSOR_RPS"} {
		t.Setenv(key, "")
	}
	for key, value := range map[string]string{"SENTRY_Q01_AGED_PROFILE": "one-hour-v1", "SENTRY_Q01_GROUP_RETENTION": "1", "SENTRY_Q01_METADATA": "1", "SENTRY_Q01_STREAM_ACCOUNTING": "1", "SENTRY_Q01_INDEXED_ARCHIVE_WORK": "1", "SENTRY_TEST_ARCHIVE": "local", "SENTRY_Q01_CASES": "mixed", "SENTRY_Q01_WARMUP": "3960", "SENTRY_Q01_SECONDS": "1800"} {
		t.Setenv(key, value)
	}
}

func TestAgedProfileRequiresRealFullLoadWindow(t *testing.T) {
	agedTestEnvironment(t)
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if c.RetentionSeconds != 3600 || c.GroupBucketSeconds != 300 || c.GroupSlots != 512 || c.DatasetGiB != 48 || c.Phases.Warmup != 3960*time.Second {
		t.Fatalf("aged profile %+v", c)
	}
	for _, bad := range []struct{ key, value string }{{"SENTRY_Q01_DATASET_GIB", "8"}, {"SENTRY_Q01_WARMUP", "3959"}, {"SENTRY_Q01_SECONDS", "1799"}, {"SENTRY_Q01_SENSOR_RPS", "764"}, {"SENTRY_Q01_HTTP_RPS", "99"}, {"SENTRY_Q01_HTTP_BYTES", "2048"}, {"SENTRY_Q01_CASES", "reserve"}, {"SENTRY_Q01_GROUP_RETENTION", "0"}, {"SENTRY_Q01_AGED_PROFILE", "unknown"}} {
		t.Run(bad.key, func(t *testing.T) {
			t.Setenv(bad.key, bad.value)
			if _, err := loadConfig(); err == nil {
				t.Fatal("invalid aged configuration accepted")
			}
		})
	}
}

func TestAgedProfileDoesNotRelaxDefaultFixtureBounds(t *testing.T) {
	agedTestEnvironment(t)
	t.Setenv("SENTRY_Q01_AGED_PROFILE", "")
	if _, err := loadConfig(); err == nil {
		t.Fatal("long warmup accepted without explicit aged profile")
	}
	t.Setenv("SENTRY_Q01_WARMUP", "30")
	t.Setenv("SENTRY_Q01_SECONDS", "180")
	t.Setenv("SENTRY_Q01_DATASET_GIB", "48")
	if _, err := loadConfig(); err == nil {
		t.Fatal("large dataset accepted without explicit aged profile")
	}
	t.Setenv("SENTRY_Q01_DATASET_GIB", "")
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if c.RetentionSeconds != 60 || c.GroupBucketSeconds != 10 || c.GroupSlots != 256 || c.DatasetGiB != 3 {
		t.Fatalf("default retention profile changed %+v", c)
	}
}

func TestAgedLogicalFootprintExcludesUnretainedAndControlRows(t *testing.T) {
	stats := map[string]any{"rows_by_bucket_complete": true, "rows_by_bucket": []bucketFootprint{{Bucket: "body", KeyBytes: 3, ValueBytes: 17}, {Bucket: "grouped/records", KeyBytes: 7, ValueBytes: 23}, {Bucket: "grouped_retired/records", ValueBytes: 100 << 30}, {Bucket: "grouped_orphan/envelopes", ValueBytes: 100 << 30}, {Bucket: "@native/slots", ValueBytes: 100 << 30}}}
	n, err := agedLogicalBytes(stats)
	if err != nil || n != 50 {
		t.Fatalf("logical footprint%d %v", n, err)
	}
	stats["rows_by_bucket_complete"] = false
	if _, err := agedLogicalBytes(stats); err == nil {
		t.Fatal("partial footprint accepted")
	}
}

func TestAgedPhysicalFootprintCountsOnlyLiveRelations(t *testing.T) {
	c, schema := footprintDatabase(t)
	ctx := context.Background()
	_, err := c.Exec(ctx, `CREATE TABLE footprint.catalog_groups(slot int,retired bool);CREATE TABLE footprint.group_data_1(value bytea);CREATE TABLE footprint.group_data_2(value bytea);INSERT INTO footprint.catalog_groups VALUES(1,false),(2,true);ALTER TABLE footprint.group_data_1 ALTER COLUMN value SET STORAGE EXTERNAL;ALTER TABLE footprint.group_data_2 ALTER COLUMN value SET STORAGE EXTERNAL;INSERT INTO footprint.group_data_1 SELECT decode(repeat('ff',16384),'hex') FROM generate_series(1,16);INSERT INTO footprint.group_data_2 SELECT decode(repeat('ff',16384),'hex') FROM generate_series(1,64)`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := readAgedPhysicalBytes(c, schema)
	if err != nil {
		t.Fatal(err)
	}
	var want int64
	if err := c.QueryRow(ctx, "SELECT pg_total_relation_size('footprint.catalog_entries')+pg_total_relation_size('footprint.group_data_1')").Scan(&want); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("retired or unrelated bytes counted: got%d want%d", got, want)
	}
}
