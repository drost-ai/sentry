package pgcat

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/catalogtest"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/jackc/pgx/v5"
)

func bucketSetup(t *testing.T) (*pgtest.Server, *pgtest.Database) {
	t.Helper()
	srv := pgtest.Shared(t)
	db := srv.NewDatabase(t)
	if _, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true, ExperimentalBucketPartitions: true}); err != nil {
		t.Fatal(err)
	}
	return srv, db
}
func bucketOpen(t *testing.T, db *pgtest.Database) *Backend {
	t.Helper()
	b, err := Open(ctx, Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true, ExperimentalWriterLanes: 3, ExperimentalBucketPartitions: true})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBucketPartitionConformance(t *testing.T) {
	dbs := map[string]*pgtest.Database{}
	var mu sync.Mutex
	catalogtest.Run(t, catalogtest.Factory{Open: func(t *testing.T) catalog.Backend {
		_, db := bucketSetup(t)
		mu.Lock()
		dbs[t.Name()] = db
		mu.Unlock()
		b := bucketOpen(t, db)
		t.Cleanup(func() { b.Close() })
		return b
	}, Reopen: func(t *testing.T) catalog.Backend {
		mu.Lock()
		db := dbs[t.Name()]
		mu.Unlock()
		return bucketOpen(t, db)
	}})
}

func TestBucketPrototypeRefusesExistingCatalogAndActiveOwner(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(tx catalog.Tx) error { return tx.Put("keep", []byte("key"), []byte("existing")) }); err != nil {
		t.Fatal(err)
	}
	opts := MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true, ExperimentalBucketPartitions: true}
	if _, err := Migrate(ctx, opts); !errors.Is(err, catalog.ErrLocked) {
		t.Fatalf("active owner not respected: %v", err)
	}
	b.Close()
	if _, err := Migrate(ctx, opts); err == nil || !strings.Contains(err.Error(), "fresh schema") {
		t.Fatalf("existing flat catalog accepted: %v", err)
	}
	b = open(t, db)
	defer b.Close()
	if err := b.View(ctx, func(tx catalog.Tx) error {
		v, err := tx.Get("keep", []byte("key"))
		if err != nil {
			return err
		}
		if string(v) != "existing" {
			t.Fatal("old data changed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestBucketVersionFenceRepeatAndSize(t *testing.T) {
	_, db := bucketSetup(t)
	if b, err := Open(ctx, Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true}); err == nil {
		b.Close()
		t.Fatal("default/old schema adapter accepted version2")
	}
	rep, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true, ExperimentalBucketPartitions: true})
	if err != nil || rep.From != 2 || len(rep.Applied) != 0 {
		t.Fatalf("repeat: %+v %v", rep, err)
	}
	b := bucketOpen(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(tx catalog.Tx) error { return tx.Put("payload", []byte("k"), bytes.Repeat([]byte("body"), 4096)) }); err != nil {
		t.Fatal(err)
	}
	got, err := b.Size(ctx)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	var children, parent int64
	if err := owner.QueryRow(ctx, `SELECT sum(pg_total_relation_size(inhrelid))::bigint,pg_total_relation_size('sentry_cat.catalog_entries') FROM pg_inherits WHERE inhparent='sentry_cat.catalog_entries'::regclass`).Scan(&children, &parent); err != nil {
		t.Fatal(err)
	}
	if parent != 0 || children <= 0 || got.Bytes < children {
		t.Fatalf("partition storage omitted: parent%d children%d reported%+v", parent, children, got)
	}
	runtime, err := pgx.Connect(ctx, db.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close(ctx)
	for _, q := range []string{"TRUNCATE sentry_cat.catalog_entries", "DROP TABLE sentry_cat.catalog_entries_p00", "SELECT * FROM sentry_cat.catalog_entries_p00"} {
		if _, err := runtime.Exec(ctx, q); err == nil {
			t.Fatalf("runtime could bypass parent privileges: %s", q)
		}
	}
}

func TestBucketDDLFailureKeepsEmptyBaseSchema(t *testing.T) {
	srv := pgtest.Shared(t)
	db := srv.NewDatabase(t)
	saved := bucketMigration
	bucketMigration.stmts = append(append([]string(nil), saved.stmts...), "NOT VALID SQL")
	_, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true, ExperimentalBucketPartitions: true})
	bucketMigration = saved
	if err == nil {
		t.Fatal("invalid DDL succeeded")
	}
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(tx catalog.Tx) error { return tx.Put("base", []byte("k"), []byte("still usable")) }); err != nil {
		t.Fatal(err)
	}
}

func TestBucketCrossPartitionAtomicityAndConcurrentJournal(t *testing.T) {
	_, db := bucketSetup(t)
	b := bucketOpen(t, db)
	defer b.Close()
	names := []string{"records", "journal", "deletion_receipts"}
	arrived := make(chan struct{}, 3)
	release := make(chan struct{})
	results := make(chan error, 3)
	for lane := catalog.LaneControl; lane < catalog.LaneCount; lane++ {
		go func(lane catalog.WriteLane) {
			first := true
			results <- b.Update(catalog.WithWriteLane(ctx, lane), func(tx catalog.Tx) error {
				n, err := tx.Counter("sequence")
				if err != nil {
					return err
				}
				if first {
					first = false
					arrived <- struct{}{}
					<-release
				}
				if err := tx.SetCounter("sequence", n+1); err != nil {
					return err
				}
				return tx.Put(names[int(lane)], []byte(fmt.Sprintf("%016x", n+1)), []byte("committed"))
			})
		}(lane)
	}
	for range 3 {
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			close(release)
			for range 3 {
				<-results
			}
			t.Fatal("partitioned lanes did not overlap")
		}
	}
	close(release)
	for range 3 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if b.Retries() < 2 || b.WriterStats().Peak != 3 {
		t.Fatal("shared journal conflict was not exercised")
	}
	boom := errors.New("abort cross-bucket writes")
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		for _, name := range names {
			if err := tx.Put(name, []byte("aborted"), []byte("must not appear")); err != nil {
				return err
			}
		}
		if err := tx.SetCounter("sequence", 99); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if err := b.View(ctx, func(tx catalog.Tx) error {
		n, err := tx.Counter("sequence")
		if err != nil {
			return err
		}
		if n != 3 {
			t.Fatalf("sequence %d", n)
		}
		positions := map[string]bool{}
		for _, name := range names {
			if err := tx.Scan(name, catalog.ScanOptions{}, func(k, v []byte) error {
				if string(k) == "aborted" || string(v) != "committed" {
					t.Fatal("aborted or corrupt value")
				}
				positions[string(k)] = true
				return nil
			}); err != nil {
				return err
			}
		}
		for n := 1; n <= 3; n++ {
			if !positions[fmt.Sprintf("%016x", n)] {
				t.Fatal("noncontiguous publication")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	var physical int
	if err := owner.QueryRow(ctx, "SELECT count(DISTINCT tableoid) FROM sentry_cat.catalog_entries").Scan(&physical); err != nil || physical < 2 {
		t.Fatalf("physical partitions %d: %v", physical, err)
	}
}

func TestBucketRealPriorBinaryRefusesSchema(t *testing.T) {
	probe := os.Getenv("SENTRY_OLD_CATALOG_PROBE")
	if probe == "" {
		t.Skip("explicit predecessor executable")
	}
	_, db := bucketSetup(t)
	cmd := exec.Command(probe)
	cmd.Env = append(os.Environ(), "SENTRY_OLD_CATALOG_DSN="+db.RuntimeDSN, "SENTRY_OLD_CATALOG_SCHEMA=sentry_cat")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("predecessor did not refuse schema2: %v %s", err, output)
	}
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	var generation int64
	if err := owner.QueryRow(ctx, "SELECT generation FROM sentry_cat.catalog_owner WHERE id=1").Scan(&generation); err != nil || generation != 0 {
		t.Fatalf("prior writer changed ownership: %d %v", generation, err)
	}
}

func TestBucketRepeatGrantsSchemaUsageToSelectedRuntimeRole(t *testing.T) {
	srv, db := bucketSetup(t)
	role := "probe_" + db.Name
	srv.Super(t, db.Name, "CREATE ROLE "+quoteIdent(role)+" NOLOGIN")
	if _, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: role, AllowInsecureLocal: true, ExperimentalBucketPartitions: true}); err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	var usage, create, read, child bool
	err = owner.QueryRow(ctx, "SELECT has_schema_privilege($1,'sentry_cat','USAGE'),has_schema_privilege($1,'sentry_cat','CREATE'),has_table_privilege($1,'sentry_cat.catalog_entries','SELECT'),has_table_privilege($1,'sentry_cat.catalog_entries_p00','SELECT')", role).Scan(&usage, &create, &read, &child)
	if err != nil || !usage || create || !read || child {
		t.Fatalf("runtime grants usage%v create%v read%v child%v: %v", usage, create, read, child, err)
	}
}
