package pgcat

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/catalogtest"
	"github.com/drost-ai/sentry/internal/pgtest"
)

var ctx = context.Background()

func setup(t *testing.T) (*pgtest.Server, *pgtest.Database) {
	t.Helper()
	srv := pgtest.Shared(t)
	db := srv.NewDatabase(t)
	if _, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
		t.Fatal(err)
	}
	return srv, db
}

func open(t *testing.T, db *pgtest.Database) *Backend {
	t.Helper()
	b, err := Open(ctx, Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true, Owner: t.Name()})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestConformance(t *testing.T) {
	dbs := map[string]*pgtest.Database{}
	var mu sync.Mutex
	catalogtest.Run(t, catalogtest.Factory{
		Open: func(t *testing.T) catalog.Backend {
			_, db := setup(t)
			mu.Lock()
			dbs[t.Name()] = db
			mu.Unlock()
			b := open(t, db)
			t.Cleanup(func() { b.Close() })
			return b
		},
		Reopen: func(t *testing.T) catalog.Backend {
			mu.Lock()
			db := dbs[t.Name()]
			mu.Unlock()
			return open(t, db)
		},
	})
}

// E03-A06/A07 (SC-03): writers in different processes (here, different
// owners would be fenced, so two transactions on separate connections of
// the same owner bypassing the in-process lock) conflict and retry; the
// in-process path never loses an update. Exercised directly on SERIALIZABLE
// transactions: two concurrent read-modify-write transactions on the same
// key cannot both commit.
func TestSerializableConflictIsDetected(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	b.Update(ctx, func(tx catalog.Tx) error { return tx.Put("c", []byte("n"), []byte("0")) })
	t1, err := b.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer t1.Rollback(ctx)
	t2, err := b.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer t2.Rollback(ctx)
	read := func(tx pgx.Tx) {
		var v []byte
		if err := tx.QueryRow(ctx, "SELECT value FROM sentry_cat.catalog_entries WHERE bucket = 'c' AND key = 'n'").Scan(&v); err != nil {
			t.Fatal(err)
		}
	}
	read(t1)
	read(t2)
	if _, err := t1.Exec(ctx, "UPDATE sentry_cat.catalog_entries SET value = '1' WHERE bucket = 'c' AND key = 'n'"); err != nil {
		t.Fatal(err)
	}
	if err := t1.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	_, err = t2.Exec(ctx, "UPDATE sentry_cat.catalog_entries SET value = '1' WHERE bucket = 'c' AND key = 'n'")
	if err == nil {
		err = t2.Commit(ctx)
	}
	if !retryable(err) {
		t.Fatalf("second writer of the same snapshot: %v (want a serialization failure)", err)
	}
}

// A process that lost ownership cannot commit: a second owner (after the
// first's lease is released, as after a lost connection) bumps the
// generation, and the old handle's next transaction is refused.
func TestStaleOwnerIsFenced(t *testing.T) {
	_, db := setup(t)
	old := open(t, db)
	if _, err := Open(ctx, Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true}); !errors.Is(err, catalog.ErrLocked) {
		t.Fatalf("second owner while the first holds the lease: %v", err)
	}
	// Simulate the lease connection being lost: release the advisory lock
	// without the old process noticing.
	old.lockConn.Exec(ctx, "SELECT pg_advisory_unlock($1)", lockKey("sentry_cat"))
	newer, err := Open(ctx, Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true, Owner: "newer"})
	if err != nil {
		t.Fatal(err)
	}
	defer newer.Close()
	if newer.Generation() != old.Generation()+1 {
		t.Fatalf("generations %d -> %d", old.Generation(), newer.Generation())
	}
	err = old.Update(ctx, func(tx catalog.Tx) error { return tx.Put("b", []byte("k"), []byte("from the stale owner")) })
	if !errors.Is(err, catalog.ErrFenced) {
		t.Fatalf("stale owner write: %v", err)
	}
	if err := newer.Update(ctx, func(tx catalog.Tx) error { return tx.Put("b", []byte("k"), []byte("current")) }); err != nil {
		t.Fatal(err)
	}
	old.Close()
	newer.View(ctx, func(tx catalog.Tx) error {
		v, _ := tx.Get("b", []byte("k"))
		if string(v) != "current" {
			t.Fatalf("value %q", v)
		}
		return nil
	})
}

// E03-A08 (SC-03): the runtime role administers no schema; a newer or
// altered schema is refused; a failed migration step leaves the schema at
// its previous version.
func TestMigrationsAndRoles(t *testing.T) {
	srv, db := setup(t)
	// Migrating again is a no-op.
	rep, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true})
	if err != nil || len(rep.Applied) != 0 || rep.From != SchemaVersion {
		t.Fatalf("second migrate %+v %v", rep, err)
	}
	// The runtime role cannot change the schema.
	conn, err := pgx.Connect(ctx, db.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	for _, ddl := range []string{"CREATE TABLE sentry_cat.x (a int)", "DROP TABLE sentry_cat.catalog_entries", "TRUNCATE sentry_cat.catalog_entries", "ALTER TABLE sentry_cat.catalog_entries ADD COLUMN x int", "INSERT INTO sentry_cat.schema_migrations VALUES (99, 'x', 'x')"} {
		if _, err := conn.Exec(ctx, ddl); err == nil {
			t.Errorf("runtime role ran %q", ddl)
		}
	}
	conn.Close(ctx)
	// The schema owner and an unrelated role cannot be the runtime.
	if _, err := Open(ctx, Options{DSN: db.OwnerDSN, Schema: "sentry_cat", AllowInsecureLocal: true}); err == nil || !strings.Contains(err.Error(), "owns the catalog schema") {
		t.Fatalf("owner as runtime: %v", err)
	}
	if _, err := Open(ctx, Options{DSN: db.OtherDSN, Schema: "sentry_cat", AllowInsecureLocal: true}); err == nil {
		t.Fatal("a role without grants opened the catalog")
	}
	if _, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_owner", AllowInsecureLocal: true}); err == nil {
		t.Fatal("migration with the owner as runtime role")
	}
	b := open(t, db)
	b.Update(ctx, func(tx catalog.Tx) error { return tx.Put("b", []byte("k"), []byte("v")) })
	b.Close()

	// A newer schema: refused by Open and by Migrate, nothing changed.
	srv.Super(t, db.Name, "INSERT INTO sentry_cat.schema_migrations (version, name, checksum) VALUES (99, 'from a newer build', 'x')")
	if _, err := Open(ctx, Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true}); err == nil || !strings.Contains(err.Error(), "newer than this binary") {
		t.Fatalf("newer schema open: %v", err)
	}
	if _, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err == nil || !strings.Contains(err.Error(), "newer than this binary") {
		t.Fatalf("newer schema migrate: %v", err)
	}
	srv.Super(t, db.Name, "DELETE FROM sentry_cat.schema_migrations WHERE version = 99", "UPDATE sentry_cat.schema_migrations SET checksum = 'altered' WHERE version = 1")
	if _, err := Open(ctx, Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true}); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("altered step: %v", err)
	}
	srv.Super(t, db.Name, "UPDATE sentry_cat.schema_migrations SET checksum = '"+migrations[0].checksum()+"' WHERE version = 1")

	// A failing step rolls back entirely and records nothing.
	saved := migrations
	migrations = append(append([]migration{}, saved...), migration{SchemaVersion + 1, "failing step", []string{
		"CREATE TABLE {{schema}}.partial (a int)",
		"SELECT 1/0",
	}})
	SchemaVersion = migrations[len(migrations)-1].version
	_, err = Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true})
	migrations, SchemaVersion = saved, saved[len(saved)-1].version
	if err == nil {
		t.Fatal("failing migration succeeded")
	}
	sconn, _ := pgx.Connect(ctx, srv.SuperDSN(db.Name))
	defer sconn.Close(ctx)
	var partial bool
	var maxV int
	sconn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'sentry_cat' AND tablename = 'partial')").Scan(&partial)
	sconn.QueryRow(ctx, "SELECT max(version) FROM sentry_cat.schema_migrations").Scan(&maxV)
	if partial || maxV != saved[len(saved)-1].version {
		t.Fatalf("failed step left partial=%v version=%d", partial, maxV)
	}
	b = open(t, db)
	defer b.Close()
	b.View(ctx, func(tx catalog.Tx) error {
		if v, _ := tx.Get("b", []byte("k")); string(v) != "v" {
			t.Fatalf("data after refused migrations: %q", v)
		}
		return nil
	})
}

// Connection strings and passwords never appear in errors; a remote host
// without verified TLS is refused before connecting.
func TestConnectionErrorsAndTransportRule(t *testing.T) {
	srv, db := setup(t)
	_, err := Open(ctx, Options{DSN: "postgres://sentry_runtime:" + srv.Password() + "@db.example.invalid:5432/x?sslmode=require", Schema: "sentry_cat"})
	if err == nil || !strings.Contains(err.Error(), "verify-full") || strings.Contains(err.Error(), srv.Password()) {
		t.Fatalf("remote without verified TLS: %v", err)
	}
	_, err = Open(ctx, Options{DSN: "postgres://sentry_runtime:" + srv.Password() + "@127.0.0.1:5432/x?sslmode=disable", Schema: "sentry_cat"})
	if err == nil || !strings.Contains(err.Error(), "verify-full") {
		t.Fatalf("loopback without the local allowance: %v", err)
	}
	wrong := strings.Replace(db.RuntimeDSN, srv.Password(), "wrong-password-secret-7f3a", 1)
	_, err = Open(ctx, Options{DSN: wrong, Schema: "sentry_cat", AllowInsecureLocal: true})
	if err == nil || strings.Contains(err.Error(), "wrong-password-secret-7f3a") || strings.Contains(err.Error(), srv.Password()) {
		t.Fatalf("authentication failure: %v", err)
	}
	_, err = Open(ctx, Options{DSN: "postgres://u:p%zz@bad", Schema: "sentry_cat"})
	if err == nil || strings.Contains(err.Error(), "p%zz") {
		t.Fatalf("unparsable DSN: %v", err)
	}
}

// A database restart breaks every connection, including the owner lease:
// writes pause (ErrLeaseLost) and resume with the same generation once the
// lease is re-established, because no other process took ownership.
func TestDatabaseRestartPausesAndResumesTheOwner(t *testing.T) {
	srv, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(tx catalog.Tx) error { return tx.Put("b", []byte("k"), []byte("before restart")) }); err != nil {
		t.Fatal(err)
	}
	gen := b.Generation()
	srv.Restart(t)
	var errs []string
	for i := 0; ; i++ {
		err := b.Update(ctx, func(tx catalog.Tx) error { return tx.Put("b", []byte("k"), []byte("after restart")) })
		if err == nil && !b.leaseLost.Load() {
			break
		}
		if err != nil {
			errs = append(errs, err.Error())
		}
		if errors.Is(err, catalog.ErrFenced) || i > 100 {
			t.Fatalf("owner did not resume after the restart: %v", errs)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if b.Generation() != gen || b.fenced.Load() {
		t.Fatalf("generation %d (was %d), fenced %v", b.Generation(), gen, b.fenced.Load())
	}
	b.View(ctx, func(tx catalog.Tx) error {
		if v, _ := tx.Get("b", []byte("k")); string(v) != "after restart" {
			t.Fatalf("value %q", v)
		}
		return nil
	})
	t.Logf("errors while the database restarted: %v", errs)
}
