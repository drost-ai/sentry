package pgtest

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// RetryProbe forces one real PostgreSQL commit to abort with SQLSTATE40001.
// Its nontransactional sequence is test-only; product journal counters must
// remain transactional. The optional callback runs after the first attempt
// has reached commit, before it is aborted and retried. It uses a separate
// superuser connection to this disposable fixture database only.
type RetryProbe struct {
	done   chan struct{}
	cancel context.CancelFunc
	mu     sync.Mutex
	err    error
}

func (p *RetryProbe) Wait(t testing.TB) {
	t.Helper()
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		t.Fatalf("serialization probe: %v", p.err)
	}
}

func (d *Database) FailCommitOnce(t testing.TB, schema, bucket string, key []byte, between func(context.Context, *pgx.Conn) error) *RetryProbe {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	conn, err := pgx.Connect(ctx, d.server.SuperDSN(d.Name))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	ns := "retry_" + randomHex(6)
	ident := func(name string) string { return pgx.Identifier{ns, name}.Sanitize() }
	table := pgx.Identifier{schema, "catalog_entries"}.Sanitize()
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		conn.Close(ctx)
		cancel()
		t.Fatal(err)
	}
	lock := int64(binary.BigEndian.Uint64(raw[:]) & ((1 << 63) - 1))
	stmts := []string{
		"CREATE SCHEMA " + pgx.Identifier{ns}.Sanitize(),
		"CREATE SEQUENCE " + ident("attempts"),
		"CREATE TABLE " + ident("selector") + " (bucket text NOT NULL, entry_key bytea)",
	}
	for _, q := range stmts {
		if _, err := conn.Exec(ctx, q); err != nil {
			conn.Close(ctx)
			cancel()
			t.Fatal(err)
		}
	}
	if _, err := conn.Exec(ctx, "INSERT INTO "+ident("selector")+" VALUES ($1,$2)", bucket, key); err != nil {
		conn.Close(ctx)
		cancel()
		t.Fatal(err)
	}
	fn := fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $probe$
 DECLARE matches boolean;
 BEGIN
  SELECT NEW.bucket=s.bucket AND (s.entry_key IS NULL OR NEW.key=s.entry_key) INTO matches FROM %s s LIMIT 1;
  IF matches THEN
   IF nextval('%s'::regclass)=1 THEN
    PERFORM pg_advisory_xact_lock(%d);
    RAISE EXCEPTION 'formal verification test: retry at commit' USING ERRCODE='40001';
   END IF;
  END IF;
  RETURN NEW;
 END $probe$`, ident("fail_first"), ident("selector"), ident("attempts"), lock)
	if _, err := conn.Exec(ctx, fn); err != nil {
		conn.Close(ctx)
		cancel()
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", lock); err != nil {
		conn.Close(ctx)
		cancel()
		t.Fatal(err)
	}
	trigger := fmt.Sprintf("CREATE CONSTRAINT TRIGGER %s AFTER INSERT OR UPDATE ON %s DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION %s()", pgx.Identifier{ns}.Sanitize(), table, ident("fail_first"))
	if _, err := conn.Exec(ctx, trigger); err != nil {
		conn.Close(ctx)
		cancel()
		t.Fatal(err)
	}
	p := &RetryProbe{done: make(chan struct{}), cancel: cancel}
	go func() {
		defer close(p.done)
		defer cancel()
		defer conn.Close(context.Background()) // releases only this connection's lock
		finish := func(err error) { p.mu.Lock(); p.err = err; p.mu.Unlock() }
		for {
			var called bool
			if err := conn.QueryRow(ctx, "SELECT is_called FROM "+ident("attempts")).Scan(&called); err != nil {
				finish(err)
				return
			}
			if called {
				break
			}
			select {
			case <-ctx.Done():
				finish(errors.New("commit probe was never reached"))
				return
			case <-time.After(time.Millisecond):
			}
		}
		if between != nil {
			if err := between(ctx, conn); err != nil {
				finish(err)
				return
			}
		}
		if _, err := conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", lock); err != nil {
			finish(err)
			return
		}
	}()
	t.Cleanup(func() { cancel(); <-p.done })
	return p
}
