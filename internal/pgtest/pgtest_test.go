package pgtest

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestServerAndRoles(t *testing.T) {
	s := Shared(t)
	db := s.NewDatabase(t)
	for _, dsn := range []string{db.OwnerDSN, db.RuntimeDSN} {
		conn, err := pgx.Connect(context.Background(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		var user string
		conn.QueryRow(context.Background(), "SELECT current_user").Scan(&user)
		conn.Close(context.Background())
		if user == "" || user == "postgres" {
			t.Fatalf("connected as %q", user)
		}
	}
	t.Logf("server %s at %s", s.Version, s.Bin)
}
