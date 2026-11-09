package pgtest

import (
	"context"
	"fmt"
	"github.com/jackc/pgx/v5"
	"testing"
)

func TestForensicPreservationMustBeExplicit(t *testing.T) {
	for _, v := range []struct {
		raw        string
		keep, fail bool
	}{{"", false, false}, {"0", false, false}, {"1", true, false}, {"true", false, true}, {"yes", false, true}} {
		t.Setenv("SENTRY_PGTEST_PRESERVE", v.raw)
		keep, err := preserveRequested()
		if keep != v.keep || (err != nil) != v.fail {
			t.Fatal(v, keep, err)
		}
	}
}

// Exercise the cleanup callback with real databases. Copying the handle changes
// only this test's policy; the shared server's default remains unchanged.
func TestForensicDatabaseCleanupRetainsOnlyExplicitOptIn(t *testing.T) {
	server := *Shared(t)
	conn, err := pgx.Connect(context.Background(), server.SuperDSN("postgres"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	for _, keep := range []bool{false, true} {
		server.preserve = keep
		var db *Database
		t.Run(fmt.Sprintf("preserve-%t", keep), func(t *testing.T) { db = server.NewDatabase(t) })
		var exists bool
		if err := conn.QueryRow(context.Background(), "SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1)", db.Name).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if exists != keep {
			t.Fatal("cleanup did not follow explicit preservation", keep, exists)
		}
		if keep {
			if _, err := conn.Exec(context.Background(), "DROP DATABASE "+db.Name+" WITH (FORCE)"); err != nil {
				t.Fatal(err)
			}
		}
	}
}
