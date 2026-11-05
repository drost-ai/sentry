package retention_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/assessments"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

func TestLifecycleCohortPartialHistoryBackupRestore(t *testing.T) {
	e, ids, m := lifecycleFixture(t, 6)
	// Preserve detailed history for one member while others become record-only.
	if err := e.st.Update(func(tx *store.Tx) error {
		return tx.ProtectEvidence("assessment", "backup-cohort-exception", e.binding.Target, []string{ids[0]})
	}); err != nil {
		t.Fatal(err)
	}
	e.advance(61 * time.Second)
	metadataSteps(t, m, 12)
	raw, err := e.ret.GetIntent(retention.KindRaw, ids[0])
	if err != nil || raw == nil {
		t.Fatal(err)
	}
	if got, err := e.ret.GetIntent(retention.KindRaw, ids[1]); err != nil || got != nil {
		t.Fatal("unprotected detailed history did not compact", err)
	}
	backup := filepath.Join(t.TempDir(), "backup")
	if _, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: e.st, Validate: retention.CheckMetadata}, backup); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		dir := filepath.Join(t.TempDir(), "restore")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		db, err := boltcat.Open(filepath.Join(dir, "catalog.db"))
		if err != nil {
			t.Fatal(err)
		}
		_, st, _, err := migrate.RestoreCopy(ctx, backup, migrate.Destination{Backend: db, StateDir: dir, Discard: func(context.Context) error { return nil }, Open: func() (*store.Store, error) {
			return store.Open(store.Options{Dir: dir, KeyFile: e.keyFile, Installation: inst, Catalog: db, Clock: e.now})
		}})
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer st.Close()
			if err := st.Update(func(tx *store.Tx) error {
				_, err := tx.BeginRestoreGeneration(store.RestorePoint{RestoreID: contract.NewID("mg")})
				return err
			}); err != nil {
				t.Fatal(err)
			}
			ret := retention.New(st, nil, nil)
			got, err := ret.GetIntent(retention.KindRaw, ids[0])
			if err != nil || got == nil || got.ID != raw.ID {
				t.Fatal("protected lookup changed on restore", err)
			}
			if got, err := ret.GetIntent(retention.KindRaw, ids[1]); err != nil || got != nil {
				t.Fatal("restore resurrected compacted detail", err)
			}
			cfg := m.Config()
			cfg.Tombstones.LookupSeconds = 60
			worker, err := retention.NewMetadata(st, cfg, []retention.ReferenceIndexer{{Name: "actions", Bucket: "actions", Index: action.IndexMetadataReferences}, {Name: "assessments", Bucket: assessments.Bucket, Index: assessments.IndexMetadataReferences}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			for n := 0; n < 16; n++ {
				if _, err := worker.Step(); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.View(func(tx *store.Tx) error {
				for n, id := range ids {
					r, err := tx.MetadataRecord(id)
					if err != nil {
						return err
					}
					if r.Found != (n == 0) {
						return errors.New("restored lifecycle lost its exception")
					}
				}
				return retention.CheckMetadata(tx)
			}); err != nil {
				t.Fatal(err)
			}
		}()
	}
}

func TestPartialLifecycleCohortRefusesRealSchema11Writer(t *testing.T) {
	probe := os.Getenv("SENTRY_SCHEMA11_WRITER_PROBE")
	if probe == "" {
		t.Skip("requires actual schema-11 predecessor")
	}
	e, ids, m := lifecycleFixture(t, 2)
	e.advance(61 * time.Second)
	metadataSteps(t, m, 8)
	if in, err := e.ret.GetIntent(retention.KindRaw, ids[0]); err != nil || in != nil {
		t.Fatal("fixture still has detailed outcome", err)
	}
	cfg := struct{ Dir, KeyFile, Installation, DSN, Schema string }{e.dir, e.keyFile, inst, e.dsn, "sentry_ret"}
	raw, _ := json.Marshal(cfg)
	path := filepath.Join(t.TempDir(), "probe.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(probe, path).CombinedOutput()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.ExitCode() != 42 || !strings.Contains(string(out), fmt.Sprintf("schema=11: unsupported catalog schema version %d", store.SchemaVersion)) {
		t.Fatalf("partial format did not fence predecessor: %s %v", out, err)
	}
	e.open()
	if in, err := e.ret.GetIntent(retention.KindRaw, ids[0]); err != nil || in != nil {
		t.Fatal("refusal altered partial history", err)
	}
	if err := e.st.View(retention.CheckMetadata); err != nil {
		t.Fatal(err)
	}
}
