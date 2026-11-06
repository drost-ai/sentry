package pgcat

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/jackc/pgx/v5"
)

func TestCounterHelperAvoidsUnrelatedRetriesAndRestoresSettings(t *testing.T) {
	_, db := setup(t)
	b := openLanes(t, db, 3)
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		if err := tx.SetCounter("journal", 7); err != nil {
			return err
		}
		return tx.SetCounter("metadata_receipt_generation", 11)
	}); err != nil {
		t.Fatal(err)
	}
	// Reproduce the plan chosen after statistics reflect the tiny table.
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, "ANALYZE sentry_cat.catalog_counters"); err != nil {
		owner.Close(ctx)
		t.Fatal(err)
	}
	owner.Close(ctx)
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	results := make(chan error, 2)
	keys := []string{"journal", "metadata_receipt_generation"}
	before := b.Retries()
	for i, key := range keys {
		go func(i int, key string) {
			first := true
			results <- b.Update(catalog.WithWriteLane(ctx, catalog.WriteLane(i)), func(tx catalog.Tx) error {
				pt := tx.(*ptx)
				var prior, after string
				if err := pt.tx.QueryRow(ctx, "SHOW enable_seqscan").Scan(&prior); err != nil {
					return err
				}
				n, err := tx.Counter(key)
				if err != nil {
					return err
				}
				if err := pt.tx.QueryRow(ctx, "SHOW enable_seqscan").Scan(&after); err != nil {
					return err
				}
				if prior != after {
					return errors.New("helper changed caller's planner setting")
				}
				if first {
					first = false
					arrived <- struct{}{}
					<-release
				}
				return tx.SetCounter(key, n+1)
			})
		}(i, key)
	}
	for range 2 {
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			close(release)
			for range 2 {
				<-results
			}
			t.Fatal("counter reads did not overlap")
		}
	}
	close(release)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if b.Retries() != before {
		t.Fatalf("independent counters required %d retries", b.Retries()-before)
	}
	if err := b.View(ctx, func(tx catalog.Tx) error {
		for i, key := range keys {
			n, err := tx.Counter(key)
			if err != nil {
				return err
			}
			if n != uint64(8+i*4) {
				t.Fatalf("counter %s=%d", key, n)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCounterHelperRunsWithInvokerPrivileges(t *testing.T) {
	_, db := setup(t)
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	runtime, err := pgx.Connect(ctx, db.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close(ctx)
	var definer, publicExecute bool
	err = owner.QueryRow(ctx, "SELECT prosecdef,EXISTS(SELECT 1 FROM aclexplode(coalesce(proacl,acldefault('f',proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE') FROM pg_proc WHERE oid='sentry_cat.counter_value(text)'::regprocedure").Scan(&definer, &publicExecute)
	if err != nil || definer || publicExecute {
		t.Fatalf("function authority definer%v public%v: %v", definer, publicExecute, err)
	}
	for _, q := range []string{"DROP FUNCTION sentry_cat.counter_value(text)", "ALTER FUNCTION sentry_cat.counter_value(text) SECURITY DEFINER"} {
		if _, err := runtime.Exec(ctx, q); err == nil {
			t.Fatalf("runtime altered helper: %s", q)
		}
	}
	if _, err := owner.Exec(ctx, "REVOKE SELECT ON sentry_cat.catalog_counters FROM sentry_runtime"); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Exec(ctx, "SELECT sentry_cat.counter_value('journal')"); err == nil {
		t.Fatal("helper bypassed caller table privileges")
	}
}

func TestCounterHelperUpgradeKeepsVersionOneData(t *testing.T) {
	srv := pgtest.Shared(t)
	db := srv.NewDatabase(t)
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	for _, q := range []string{"CREATE SCHEMA sentry_cat", "REVOKE ALL ON SCHEMA sentry_cat FROM PUBLIC", "CREATE TABLE sentry_cat.schema_migrations(version int PRIMARY KEY,name text NOT NULL,checksum text NOT NULL,applied_at timestamptz NOT NULL DEFAULT now(),applied_by text NOT NULL DEFAULT current_user)"} {
		if _, err := owner.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range migrations[0].stmts {
		if _, err := owner.Exec(ctx, strings.ReplaceAll(q, "{{schema}}", "sentry_cat")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := owner.Exec(ctx, "INSERT INTO sentry_cat.schema_migrations(version,name,checksum) VALUES(1,$1,$2)", migrations[0].name, migrations[0].checksum()); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, "INSERT INTO sentry_cat.catalog_entries VALUES('kept','key','value'); INSERT INTO sentry_cat.catalog_counters VALUES('kept',42)"); err != nil {
		t.Fatal(err)
	}
	rep, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true})
	if err != nil || rep.From != 1 || rep.To != SchemaVersion || len(rep.Applied) != SchemaVersion-1 || rep.Applied[0] != 2 {
		t.Fatalf("upgrade %+v: %v", rep, err)
	}
	b := open(t, db)
	defer b.Close()
	if err := b.View(ctx, func(tx catalog.Tx) error {
		v, err := tx.Get("kept", []byte("key"))
		if err != nil {
			return err
		}
		if string(v) != "value" {
			t.Fatal("record changed")
		}
		n, err := tx.Counter("kept")
		if n != 42 {
			t.Fatal("counter changed")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if probe := os.Getenv("SENTRY_OLD_CATALOG_PROBE"); probe != "" {
		cmd := exec.Command(probe)
		cmd.Env = append(os.Environ(), "SENTRY_OLD_CATALOG_DSN="+db.RuntimeDSN, "SENTRY_OLD_CATALOG_SCHEMA=sentry_cat")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("predecessor did not refuse: %v %s", err, out)
		}
	}
}
