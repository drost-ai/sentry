package pgtest

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestExpandedPredicateProfileUsesDurableSerializableServer(t *testing.T) {
	expected := []string{"1024", "512", "16"}
	switch os.Getenv("SENTRY_PGTEST_PREDICATE_PROFILE") {
	case "expanded":
	case "precise":
		expected = []string{"4096", "8192", "32"}
	default:
		t.Skip("explicit diagnostic profile")
	}
	s := Shared(t)
	db := s.NewDatabase(t)
	conn, err := pgx.Connect(context.Background(), db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	var a, b, c, fsync, full, sync string
	err = conn.QueryRow(context.Background(), "SELECT current_setting('max_pred_locks_per_transaction'),current_setting('max_pred_locks_per_relation'),current_setting('max_pred_locks_per_page'),current_setting('fsync'),current_setting('full_page_writes'),current_setting('synchronous_commit')").Scan(&a, &b, &c, &fsync, &full, &sync)
	if err != nil || a != expected[0] || b != expected[1] || c != expected[2] || fsync != "on" || full != "on" || sync != "on" {
		t.Fatalf("profile %q %q %q durability %q %q %q: %v", a, b, c, fsync, full, sync, err)
	}
	tx, err := conn.BeginTx(context.Background(), pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	var isolation string
	if err := tx.QueryRow(context.Background(), "SHOW transaction_isolation").Scan(&isolation); err != nil || isolation != "serializable" {
		t.Fatalf("isolation %q: %v", isolation, err)
	}
}
