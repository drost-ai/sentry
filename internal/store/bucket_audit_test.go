package store

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/pgtest"
)

func beginBucketAudit(t *testing.T, names ...string) {
	t.Helper()
	writerdiag.Enable(true)
	writerdiag.Reset()
	stop, err := writerdiag.StartBucketAudit(names, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stop(); writerdiag.Enable(false) })
}

func TestCommittedBucketAuditExcludesAbortAndSavepointWork(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	const b = "audit_fixture"
	if err := s.Update(func(tx *Tx) error { return tx.PutRaw(b, "delete-me", []byte("old")) }); err != nil {
		t.Fatal(err)
	}
	beginBucketAudit(t, b, "audit_counter")
	err := s.Update(func(tx *Tx) error {
		if err := tx.PutRaw(b, "secret-key", []byte("old-secret-value")); err != nil {
			return err
		}
		if err := tx.PutRaw(b, "secret-key", []byte("final")); err != nil {
			return err
		}
		sp := tx.Savepoint()
		if err := tx.Delete(b, "secret-key"); err != nil {
			return err
		}
		if err := tx.PutRaw(b, "rolled-back", []byte("never")); err != nil {
			return err
		}
		tx.RollbackTo(sp)
		if err := tx.Delete(b, "delete-me"); err != nil {
			return err
		}
		_, err := tx.NextSequence("audit_counter")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error { tx.PutRaw(b, "aborted-secret", []byte("aborted-value")); return errTestRollback }); err != errTestRollback {
		t.Fatal(err)
	}
	snap := writerdiag.Take().BucketAudit
	if snap == nil || snap.Transactions != 1 || len(snap.Writes) != 2 || snap.UnlistedMutations != 0 {
		t.Fatal(snap)
	}
	for _, w := range snap.Writes {
		switch w.Bucket {
		case b:
			if w.Puts != 1 || w.Deletes != 1 || w.KeyBytes != uint64(len("secret-key")+len("delete-me")) || w.ValueBytes != 5 {
				t.Fatal(w)
			}
		case "audit_counter":
			if w.CounterWrites != 1 || w.Puts+w.Deletes != 0 {
				t.Fatal(w)
			}
		default:
			t.Fatal(w)
		}
	}
	raw, _ := json.Marshal(snap)
	for _, secret := range []string{"secret-key", "old-secret-value", "final", "rolled-back", "aborted-secret", "aborted-value"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("audit leaked record data", secret)
		}
	}
}

func TestCommittedBucketAuditCountsRetriedCommitOnce(t *testing.T) {
	e := newEnv(t)
	db := pgtest.Shared(t).NewDatabase(t)
	if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: pgSchema, RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
		t.Fatal(err)
	}
	e.runtimeDSN = db.RuntimeDSN
	s := e.open(t, nil)
	defer s.Close()
	const bucket = "audit_fixture"
	probe := db.FailCommitOnce(t, pgSchema, bucket, []byte("retry"), nil)
	beginBucketAudit(t, bucket)
	attempts := 0
	if err := s.Update(func(tx *Tx) error { attempts++; return tx.PutRaw(bucket, "retry", []byte("committed")) }); err != nil {
		t.Fatal(err)
	}
	probe.Wait(t)
	snap := writerdiag.Take().BucketAudit
	if attempts < 2 || snap == nil || snap.Transactions != 1 || len(snap.Writes) != 1 || snap.Writes[0].Puts != 1 || snap.Writes[0].ValueBytes != 9 {
		t.Fatal("aborted attempt was counted", attempts, snap)
	}
}

func TestCommittedBucketAuditGroupsDoNotDoubleCountChildren(t *testing.T) {
	s := newEnv(t).open(t, nil)
	defer s.Close()
	beginBucketAudit(t, "audit_fixture")
	start := s.Commits()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			err := s.UpdateGrouped(func(tx *Tx) error {
				if err := tx.PutRaw("audit_fixture", string(rune('a'+i)), []byte{byte(i)}); err != nil {
					return err
				}
				if i < 2 {
					return errTestRollback
				}
				return nil
			})
			if i < 2 && err != errTestRollback || i >= 2 && err != nil {
				t.Errorf("group result %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	snap := writerdiag.Take().BucketAudit
	if snap == nil || snap.Transactions != s.Commits()-start || len(snap.Writes) != 1 || snap.Writes[0].Class != writerdiag.ClassGroup || snap.Writes[0].Puts != 6 || snap.Writes[0].ValueBytes != 6 {
		t.Fatal("group child rollback or duplicate count", snap)
	}
}
