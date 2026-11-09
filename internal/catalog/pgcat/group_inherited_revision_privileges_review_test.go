package pgcat

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestReviewInheritedRevisionPrivilegeRefusedBeforeOwnerAndExplicitlyRepaired(t *testing.T) {
	for _, privilege := range []string{"UPDATE(value_revision)", "INSERT(key_revision)"} {
		t.Run(privilege, func(t *testing.T) {
			srv, db := setup(t)
			super, err := pgx.Connect(ctx, srv.SuperDSN(db.Name))
			if err != nil {
				t.Fatal(err)
			}
			defer super.Close(ctx)
			owner, err := pgx.Connect(ctx, db.OwnerDSN)
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close(ctx)
			role := pgx.Identifier{fmt.Sprintf("review_revision_%d", time.Now().UnixNano())}.Sanitize()
			if _, err := super.Exec(ctx, "CREATE ROLE "+role+" NOLOGIN"); err != nil {
				t.Fatal(err)
			}
			if _, err := owner.Exec(ctx, "GRANT "+privilege+" ON sentry_cat.catalog_groups TO "+role); err != nil {
				t.Fatal(err)
			}
			if _, err := super.Exec(ctx, "GRANT "+role+" TO sentry_runtime"); err != nil {
				t.Fatal(err)
			}
			var before string
			if err := owner.QueryRow(ctx, "SELECT row_to_json(o)::text FROM sentry_cat.catalog_owner o WHERE id=1").Scan(&before); err != nil {
				t.Fatal(err)
			}
			refused := func() {
				t.Helper()
				b, err := Open(ctx, Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true})
				if b != nil {
					b.Close()
				}
				if err == nil || !strings.Contains(err.Error(), "native revision fences") {
					t.Fatal("effective inherited revision right accepted", err)
				}
				var after string
				if err := owner.QueryRow(ctx, "SELECT row_to_json(o)::text FROM sentry_cat.catalog_owner o WHERE id=1").Scan(&after); err != nil {
					t.Fatal(err)
				}
				if before != after {
					t.Fatal("unsafe role changed exact owner row", before, after)
				}
			}
			refused()
			if _, err := Migrate(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
				t.Fatal(err)
			}
			refused() // Idempotent migration cannot erase grants from another role.
			if _, err := super.Exec(ctx, "REVOKE "+role+" FROM sentry_runtime"); err != nil {
				t.Fatal(err)
			}
			b := open(t, db)
			b.Close()
		})
	}
}
