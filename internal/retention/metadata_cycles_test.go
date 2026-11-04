package retention_test

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/assessments"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/jackc/pgx/v5"
)

type footprint struct {
	Rows       int   `json:"rows"`
	KeyBytes   int64 `json:"key_bytes"`
	ValueBytes int64 `json:"value_bytes"`
}

// This opt-in fixture advances a test clock through complete history cycles.
// It measures storage, not sustained throughput or an approved production preset.
func TestMetadataHistoryCycles(t *testing.T) {
	if os.Getenv("SENTRY_METADATA_CYCLES") != "1" {
		t.Skip("opt-in multi-history-cycle storage measurement")
	}
	e := newEnv(t)
	e.st.Close()
	e.journal = store.JournalLimits{RetainSeconds: 60}
	e.open()
	cfg := retention.MetadataConfig{Journal: e.journal}
	cfg.Outcomes.LookupSeconds = 60
	cfg.Outcomes.ReceiptRetainSeconds = 180
	cfg.Tombstones.LookupSeconds = 60
	m, err := retention.NewMetadata(e.st, cfg, []retention.ReferenceIndexer{{Name: "actions", Bucket: "actions", Index: action.IndexMetadataReferences}, {Name: "assessments", Bucket: assessments.Bucket, Index: assessments.IndexMetadataReferences}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var pg *pgx.Conn
	var walStart string
	if e.dsn != "" {
		u, err := url.Parse(e.dsn)
		if err != nil {
			t.Fatal(err)
		}
		pg, err = pgx.Connect(ctx, pgtest.Shared(t).SuperDSN(strings.TrimPrefix(u.Path, "/")))
		if err != nil {
			t.Fatal(err)
		}
		defer pg.Close(ctx)
		if err := pg.QueryRow(ctx, "SELECT pg_current_wal_lsn()::text").Scan(&walStart); err != nil {
			t.Fatal(err)
		}
	}
	// Current expiry must also retire the per-blob retry hash. This does not
	// classify orphan hashes left by older binaries whose blob links are gone.
	blobHashes := func() int {
		n := 0
		if err := e.st.View(func(tx *store.Tx) error {
			return tx.ForEach("meta", "blobsha/", "", func(_ string, _ []byte) error { n++; return nil })
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const cycles = 6
	const perCycle = 128
	protected := []string{}
	for cycle := 1; cycle <= cycles; cycle++ {
		ids := []string{}
		for i := 0; i < perCycle; i++ {
			ids = append(ids, e.commitInline("/metadata-cycle", []byte("cycle body")))
		}
		if n := blobHashes(); n != perCycle {
			t.Fatalf("blob hash fixture was not exercised: %d rows", n)
		}
		// One deliberately retained reference per cycle. Every other record is
		// unprotected. Use the same reference marker the real assessment writer uses.
		if err := e.st.Update(func(tx *store.Tx) error {
			return tx.ProtectEvidence("assessment", contract.NewID("as"), "demo-web", ids[:1])
		}); err != nil {
			t.Fatal(err)
		}
		protected = append(protected, ids[0])
		settleAll(t, e)
		e.archiveAll()
		if cycle == 1 {
			e.apply(e.spec(time.Minute, time.Minute))
		}
		e.advance(2 * time.Minute)
		e.run()
		e.advance(2 * time.Minute)
		metadataSteps(t, m, 80)
		e.advance(4 * time.Minute)
		metadataSteps(t, m, 80)
		if err := e.st.View(func(tx *store.Tx) error {
			for _, id := range ids[1:] {
				r, err := tx.MetadataRecord(id)
				if err != nil {
					return err
				}
				if r.Found {
					return fmt.Errorf("unprotected tombstone did not retire: %s", id)
				}
			}
			for _, id := range protected {
				r, err := tx.MetadataRecord(id)
				if err != nil {
					return err
				}
				if !r.Found {
					return fmt.Errorf("protected record removed: %s", id)
				}
			}
			return retention.CheckMetadata(tx)
		}); err != nil {
			t.Fatal(err)
		}
		if n := blobHashes(); n != 0 {
			t.Fatalf("expired bodies retained %d retry hashes", n)
		}
		logical := map[string]footprint{}
		if err := e.st.Snapshot(ctx, func(_ *store.Tx, raw catalog.Tx, buckets []string) error {
			for _, b := range buckets {
				f := footprint{}
				if err := raw.Scan(b, catalog.ScanOptions{}, func(k, v []byte) error {
					f.Rows++
					f.KeyBytes += int64(len(k))
					f.ValueBytes += int64(len(v))
					return nil
				}); err != nil {
					return err
				}
				if f.Rows > 0 {
					logical[b] = f
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for _, b := range []string{"deletion_receipts", "deletion_receipt_ranges", "metadata_tombstone_due", "journal", "journal_by_recorded_time"} {
			if f := logical[b]; f.Rows != 0 {
				t.Fatalf("%s retained unprotected lifecycle data: %+v", b, f)
			}
		}
		if logical["metadata_outcome_references"].Rows != cycle {
			t.Fatalf("outcome back-references differ from retained protection count: %+v", logical["metadata_outcome_references"])
		}
		physical, _, err := e.st.CatalogSize(ctx)
		if err != nil {
			t.Fatal(err)
		}
		report := map[string]any{"cycle": cycle, "records_per_cycle": perCycle, "protected_records": len(protected), "blob_retry_hash_rows": blobHashes(), "backend": e.st.Catalog().Kind, "logical": logical, "physical_before_vacuum": physical}
		if pg != nil {
			var wal string
			var table, indexes, dead int64
			if err := pg.QueryRow(ctx, "SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), $1::pg_lsn)::text, pg_relation_size('sentry_ret.catalog_entries'), pg_indexes_size('sentry_ret.catalog_entries')", walStart).Scan(&wal, &table, &indexes); err != nil {
				t.Fatal(err)
			}
			report["wal_bytes_since_start"] = wal
			report["table_bytes_before_vacuum"] = table
			report["index_bytes_before_vacuum"] = indexes
			if _, err := pg.Exec(ctx, "VACUUM (ANALYZE) sentry_ret.catalog_entries"); err != nil {
				t.Fatal(err)
			}
			if err := pg.QueryRow(ctx, "SELECT n_dead_tup FROM pg_stat_user_tables WHERE schemaname='sentry_ret' AND relname='catalog_entries'").Scan(&dead); err != nil {
				t.Fatal(err)
			}
			physical, _, err = e.st.CatalogSize(ctx)
			if err != nil {
				t.Fatal(err)
			}
			report["physical_after_vacuum"] = physical
			report["dead_tuples_after_vacuum"] = dead
		}
		data, _ := json.Marshal(report)
		t.Logf("METADATA_CYCLE %s", data)
	}
}
