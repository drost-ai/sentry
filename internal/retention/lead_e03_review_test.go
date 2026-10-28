package retention_test

import (
	"bytes"
	"errors"
	"github.com/drost-ai/sentry/internal/contract"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func TestLeadE03RetentionHonorsPolicyChangeBeforeDispatch(t *testing.T) {
	for _, mode := range []string{"disable", "extend"} {
		t.Run(mode, func(t *testing.T) {
			e := newEnv(t)
			id := e.commit("/ordinary-record", []byte("ordinary synthetic body"))
			e.archiveAll()
			e.apply(e.spec(time.Hour, 1000*time.Hour))
			e.advance(2 * time.Hour)
			changed := false
			e.ret.Faults = &retention.Faults{BeforeDispatch: func() error {
				if !changed {
					changed = true
					spec := e.spec(100*time.Hour, 1000*time.Hour)
					if mode == "disable" {
						spec.Enabled = false
					}
					e.apply(spec)
				}
				return nil
			}}
			e.run()
			if err := e.readErr(id); err != nil {
				t.Fatalf("record expired after current policy %s before dispatch: %v", mode, err)
			}
		})
	}
}

func TestLeadE03RetentionIncludesLateObservations(t *testing.T) {
	e := newEnv(t)
	start := e.now()
	first := e.commit("/first", []byte("first"))
	rec, _, err := e.st.RawRecord(first)
	if err != nil {
		t.Fatal(err)
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, 1000*time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	e.seq++
	rec.Identity.Sequence = e.seq
	rec.ObservedAt = start.Add(-time.Minute)
	rec.CompletedAt = rec.ObservedAt
	rec.SealedAt = e.now()
	rec.HTTP.Request.RequestURI = "/delayed-record"
	if _, err := e.st.StageBlob(e.binding, e.epoch, e.seq, contract.PartRequestBody, sum([]byte("first")), bytes.NewReader([]byte("first"))); err != nil {
		t.Fatal(err)
	}
	receipt, err := e.st.CommitRecord(e.binding, rec, e.ing.Project)
	if err != nil {
		t.Fatal(err)
	}
	late := receipt.EvidenceID
	e.archiveAll()
	for i := 0; i < 3; i++ {
		e.advance(2 * time.Minute)
		if err := e.st.Update(func(tx *store.Tx) error {
			return work.Enqueue(tx, retention.Queue, work.LaneBulk, "t:demo-web", e.now(), nil)
		}); err != nil {
			t.Fatal(err)
		}
		e.run()
	}
	if err := e.readErr(late); !errors.Is(err, store.ErrExpired) {
		t.Fatalf("eligible late observation not expired after repeated passes: %v", err)
	}
}

func TestLeadE03BackupRefusesMissingReferencedLocalBlob(t *testing.T) {
	e := newEnv(t)
	id := e.commit("/backup-record", []byte("ordinary backup body"))
	moved := 0
	err := filepath.WalkDir(e.st.BlobDir(), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".ssb") {
			moved++
			return os.Rename(p, filepath.Join(t.TempDir(), d.Name()))
		}
		return nil
	})
	if err != nil || moved == 0 {
		t.Fatalf("fixture preparation: moved=%d err=%v", moved, err)
	}
	if err := e.readErr(id); err == nil {
		t.Fatal("fixture still readable")
	}
	m, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: e.st, Archive: archive.BackupFacts}, filepath.Join(t.TempDir(), "backup"))
	if err == nil {
		t.Fatalf("backup accepted missing referenced payload: files=%d pending=%d", m.BlobFiles, len(m.PendingArchive))
	}
}
