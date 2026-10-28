package pgcat

import (
	"errors"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

// committed runs a write transaction and returns the synchronous_commit
// setting it committed under.
func committed(t *testing.T, b *Backend) (string, error) {
	t.Helper()
	setting, _, err := committedOn(t, b)
	return setting, err
}

// committedOn also returns the server process of the connection.
func committedOn(t *testing.T, b *Backend) (string, int, error) {
	t.Helper()
	var setting string
	var pid int
	err := b.Update(ctx, func(tx catalog.Tx) error {
		if err := tx.(*ptx).tx.QueryRow(ctx, "SELECT current_setting('synchronous_commit'), pg_backend_pid()").Scan(&setting, &pid); err != nil {
			return err
		}
		return tx.Put("ordinary", []byte("key"), []byte("value"))
	})
	return setting, pid, err
}

// E03-A06/A12 (SC-03, SL-02): asynchronous commit configured for the
// runtime role or the database is replaced by a commit that waits for the
// WAL flush, also on connections opened after a reconnect; a stronger
// setting is kept.
func TestDurableCommitOverridesRoleAndDatabaseSettings(t *testing.T) {
	srv, db := setup(t)
	for _, c := range []struct {
		name, set, reset, want string
	}{
		{"role", "ALTER ROLE sentry_runtime IN DATABASE " + db.Name + " SET synchronous_commit = off", "ALTER ROLE sentry_runtime IN DATABASE " + db.Name + " RESET synchronous_commit", "on"},
		{"database", "ALTER DATABASE " + db.Name + " SET synchronous_commit = off", "ALTER DATABASE " + db.Name + " RESET synchronous_commit", "on"},
		{"stronger", "ALTER DATABASE " + db.Name + " SET synchronous_commit = remote_apply", "ALTER DATABASE " + db.Name + " RESET synchronous_commit", "remote_apply"},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv.Super(t, db.Name, c.set)
			defer srv.Super(t, db.Name, c.reset)
			b, err := Open(ctx, Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true, Owner: t.Name(), MaxConns: 1})
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			got, before, err := committedOn(t, b)
			if err != nil || got != c.want {
				t.Fatalf("committed under synchronous_commit=%q: %v", got, err)
			}
			// The server ends the pool's connections (not the owner lease's);
			// new ones are opened.
			srv.Super(t, "postgres", "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'sentry_runtime' AND datname = '"+db.Name+"' AND pid NOT IN (SELECT pid FROM pg_locks WHERE locktype = 'advisory')")
			var after int
			for i := 0; i < 5; i++ {
				if got, after, err = committedOn(t, b); err == nil {
					break
				}
			}
			if err != nil || got != c.want || after == before {
				t.Fatalf("after a reconnect (server process %d, then %d), committed under synchronous_commit=%q: %v", before, after, got, err)
			}
		})
	}
}

// E03-A06 (SC-03, SL-02): a write transaction on a connection whose
// session turned asynchronous commit on refuses to commit.
func TestAsyncSessionRefusesToCommit(t *testing.T) {
	_, db := setup(t)
	b, err := Open(ctx, Options{DSN: db.RuntimeDSN, Schema: "sentry_cat", AllowInsecureLocal: true, Owner: t.Name(), MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	conn, err := b.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "SET synchronous_commit TO off"); err != nil {
		t.Fatal(err)
	}
	conn.Release()
	if _, err := committed(t, b); !errors.Is(err, ErrAsyncCommit) {
		t.Fatalf("commit on an asynchronous session: %v", err)
	}
	var v []byte
	b.View(ctx, func(tx catalog.Tx) error { v, _ = tx.Get("ordinary", []byte("key")); return nil })
	if v != nil {
		t.Fatal("the refused transaction committed")
	}
}

// E03-A06 (SC-03, SL-02): a server whose commits are not crash-safe is
// refused whatever a session sets; the shared test server runs with both
// settings on and is accepted.
func TestServerDurabilityPrerequisites(t *testing.T) {
	if checkServerDurability("on", "on") != nil {
		t.Fatal("a durable server was refused")
	}
	for _, c := range [][2]string{{"off", "on"}, {"on", "off"}} {
		if err := checkServerDurability(c[0], c[1]); err == nil {
			t.Fatalf("fsync=%s full_page_writes=%s accepted", c[0], c[1])
		}
	}
	_, db := setup(t)
	open(t, db).Close()
}
