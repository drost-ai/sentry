package archive

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/jackc/pgx/v5"
)

func TestPostgreSQLPendingHealthReadExperiment(t *testing.T) {
	if os.Getenv("SENTRY_PENDING_HEALTH_READ_EXPERIMENT") != "1" {
		t.Skip("explicit disposable PostgreSQL health-read timing")
	}
	ctx := t.Context()
	server := pgtest.Shared(t)
	database := server.NewDatabase(t)
	const schema = "archive_probe"
	migrated, err := pgcat.Migrate(ctx, pgcat.MigrateOptions{OwnerDSN: database.OwnerDSN, Schema: schema, RuntimeRole: "sentry_runtime", AllowInsecureLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	db, err := pgcat.Open(ctx, pgcat.Options{DSN: database.RuntimeDSN, Schema: schema, AllowInsecureLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	p := t.TempDir()
	keyfile := filepath.Join(p, "catalog.key")
	if _, err := seal.GenerateKeyFile(keyfile, "pending-health-read"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(store.Options{Dir: filepath.Join(p, "store"), KeyFile: keyfile, Installation: "pending-health-read", Catalog: db})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	conn, err := pgx.Connect(ctx, database.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(ctx) })
	t.Logf("PostgreSQL %s schema %v; native repeatable-read catalog transaction; no production data", server.Version, migrated)
	if _, err := conn.Exec(ctx, `INSERT INTO archive_probe.catalog_entries (bucket,key,value)
		SELECT CASE WHEN i%2=0 THEN 'records' ELSE 'journal' END,
		       convert_to(lpad(i::text,20,'0'),'UTF8'), decode(repeat('01020304',16),'hex')
		FROM generate_series(1,250000) i`); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 21, 5, 0, 0, 0, time.UTC)
	oldest := now.Add(-450 * time.Second)
	key := func(i int) []byte {
		var raw [16]byte
		binary.BigEndian.PutUint64(raw[:], uint64(i+1))
		return []byte(fmt.Sprintf("%016x\x00ev1_%x", oldest.Add(time.Duration(i/8)*time.Millisecond).UnixNano(), raw))
	}
	seed := func(start, end int) {
		t.Helper()
		order := rand.New(rand.NewSource(int64(start) + 193)).Perm(end - start)
		n, err := conn.CopyFrom(ctx, pgx.Identifier{schema, "catalog_entries"}, []string{"bucket", "key", "value"},
			pgx.CopyFromSlice(len(order), func(i int) ([]any, error) {
				return []any{"custody_pending", key(start + order[i]), []byte{1, byte(i & 7)}}, nil
			}))
		if err != nil || n != int64(end-start) {
			t.Fatalf("seed inserted %d, error %v", n, err)
		}
	}
	timing := func(label string, rows, limit int, eligible bool) {
		t.Helper()
		if err := st.View(func(tx *store.Tx) error {
			count, first, handled, err := tx.OrdinaryCustodyPendingHead(limit)
			if handled != eligible || (handled && (first != string(key(0)) || count != min(rows, max(1, limit)))) {
				t.Fatalf("%s unexpected fast path scope/count %t %d", label, handled, count)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		read := func(f func(*store.Tx, time.Time, int) (Stats, error)) (Stats, time.Duration) {
			var stats Stats
			start := time.Now()
			err := st.View(func(tx *store.Tx) error {
				var err error
				stats, err = f(tx, now, limit)
				return err
			})
			elapsed := time.Since(start)
			if err != nil || stats != (Stats{Pending: min(rows, max(1, limit)), OldestPending: now.Sub(oldest)}) {
				t.Fatalf("%s changed statistics: %+v %v", label, stats, err)
			}
			return stats, elapsed
		}
		read(pendingOverview)
		read(healthPendingOverview)
		var legacy, proposal, paired []time.Duration
		for i := range 16 {
			var a, b time.Duration
			if i%2 == 0 {
				_, a = read(pendingOverview)
				_, b = read(healthPendingOverview)
			} else {
				_, b = read(healthPendingOverview)
				_, a = read(pendingOverview)
			}
			legacy, proposal = append(legacy, a), append(proposal, b)
			paired = append(paired, b-a)
			t.Logf("pair %s %02d legacy_ns=%d proposed_ns=%d", label, i, a.Nanoseconds(), b.Nanoseconds())
		}
		slices.Sort(legacy)
		slices.Sort(proposal)
		slices.Sort(paired)
		t.Logf("result %s rows=%d limit=%d guard=%t samples=16 old_p50=%s new_p50=%s old_p95=%s new_p95=%s paired_delta_p50=%s",
			label, rows, limit, eligible, (legacy[7]+legacy[8])/2, (proposal[7]+proposal[8])/2, legacy[15], proposal[15], (paired[7]+paired[8])/2)
	}
	explain := func(label string) {
		t.Helper()
		rows, err := conn.Query(ctx, `EXPLAIN (ANALYZE, BUFFERS) SELECT
		(SELECT count(*) FROM (SELECT key FROM archive_probe.catalog_entries WHERE bucket='custody_pending' ORDER BY key LIMIT $1) bounded),
		(SELECT key FROM archive_probe.catalog_entries WHERE bucket='custody_pending' ORDER BY key LIMIT 1)`, 100000)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			t.Logf("explain %s %s", label, line)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	seed(0, 59111)
	server.Super(t, database.Name, `ANALYZE archive_probe.catalog_entries`)
	timing("59111-before-vacuum", 59111, 100000, true)
	explain("59111-before-vacuum")
	server.Super(t, database.Name, `VACUUM (ANALYZE) archive_probe.catalog_entries`)
	timing("59111-vacuumed", 59111, 100000, true)
	explain("59111-vacuumed")
	timing("59111-cap-1", 59111, 1, true)
	if err := st.ConfigureEvidenceGroups(store.GroupRetention{
		JournalSeconds: 600, HistorySeconds: 600, BucketSeconds: 10,
		RawSeconds: 60, DerivedSeconds: 60, Slots: 48, MaxRecords: 100000,
		MaxSources: 8, MaxProtectedRecords: 1024, MaxProtectedBytes: 128 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.EnableGroupKeyRouting(); err != nil {
		t.Fatal(err)
	}
	if err := db.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		for i := range 48 {
			name := fmt.Sprintf("legacy_decoy_%03d", i)
			if err := g.CreateGroup(name); err != nil {
				return err
			}
			if err := g.PutGroup(name, "records", []byte(name), []byte{1, 1}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	timing("59111-48-irrelevant-groups", 59111, 100000, true)
	if err := db.Update(ctx, func(raw catalog.Tx) error {
		return raw.(catalog.GroupTx).PutGroup("legacy_decoy_000", "custody_pending", key(0), []byte{1, 128})
	}); err != nil {
		t.Fatal(err)
	}
	timing("59111-one-group-override", 59111, 100000, false)
	var guardDurations []time.Duration
	for range 64 {
		if err := st.View(func(tx *store.Tx) error {
			start := time.Now()
			_, _, handled, err := tx.OrdinaryCustodyPendingHead(100000)
			guardDurations = append(guardDurations, time.Since(start))
			if handled {
				t.Fatal("grouped override cannot use the plain aggregate")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(guardDurations)
	t.Logf("fallback guard-only incremental work samples=64 p50=%s p95=%s max=%s", (guardDurations[31]+guardDurations[32])/2, guardDurations[60], guardDurations[63])
	if err := db.Update(ctx, func(raw catalog.Tx) error {
		return raw.(catalog.GroupTx).RetireGroup("legacy_decoy_000")
	}); err != nil {
		t.Fatal(err)
	}
	seed(59111, 121337)
	timing("121337-cap-100000", 121337, 100000, true)
}
