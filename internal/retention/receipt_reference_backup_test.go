package retention_test

import (
	"context"
	"encoding/json"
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

func TestDirectReceiptReferencesSurviveBackupAndRestore(t *testing.T) {
	for _, partial := range []bool{false, true} {
		t.Run(fmt.Sprintf("partial=%v", partial), func(t *testing.T) {
			e, ids := terminalFixture(t, 1, true)
			id := ids[0]
			if partial {
				if err := e.st.Update(func(tx *store.Tx) error {
					var p map[string]any
					if _, err := tx.Get("deletion_catalog_pairs", id, &p); err != nil {
						return err
					}
					p["derived"].(map[string]any)["updated_at"] = e.now().Add(120 * time.Second)
					return tx.Put("deletion_catalog_pairs", id, p)
				}); err != nil {
					t.Fatal(err)
				}
			}
			m := metadataService(t, e, 60)
			metadataSteps(t, m, 6)
			e.advance(61 * time.Second)
			metadataSteps(t, m, 8)
			var before []byte
			if err := e.st.View(func(tx *store.Tx) error {
				before = append([]byte(nil), tx.GetRaw("deletion_intent_of", retention.KindRaw+"\x00"+id)...)
				if !strings.HasPrefix(string(before), refPrefix) {
					t.Fatal("backup fixture has no direct reference")
				}
				return retention.CheckMetadata(tx)
			}); err != nil {
				t.Fatal(err)
			}
			backup := filepath.Join(t.TempDir(), "backup")
			if _, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: e.st, Validate: retention.CheckMetadata}, backup); err != nil {
				t.Fatal(err)
			}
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
			defer st.Close()
			if err := st.Update(func(tx *store.Tx) error {
				_, err := tx.BeginRestoreGeneration(store.RestorePoint{RestoreID: contract.NewID("mg")})
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.View(func(tx *store.Tx) error {
				if string(tx.GetRaw("deletion_intent_of", retention.KindRaw+"\x00"+id)) != string(before) {
					t.Fatal("restore rewrote the proof reference")
				}
				return retention.CheckMetadata(tx)
			}); err != nil {
				t.Fatal(err)
			}
			cfg := m.Config()
			cfg.Tombstones.LookupSeconds = 60
			rm, err := retention.NewMetadata(st, cfg, []retention.ReferenceIndexer{{Name: "actions", Bucket: "actions", Index: action.IndexMetadataReferences}, {Name: "assessments", Bucket: assessments.Bucket, Index: assessments.IndexMetadataReferences}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if partial {
				e.advance(120 * time.Second)
			}
			if result := metadataSteps(t, rm, 12); result.Tombstones != 1 {
				t.Fatalf("restored references did not retire: %+v", result)
			}
			if err := st.View(func(tx *store.Tx) error {
				for _, phase := range []string{retention.KindRaw, retention.KindDerived} {
					if tx.GetRaw("deletion_intent_of", phase+"\x00"+id) != nil {
						t.Fatal("restored orphan reference")
					}
				}
				return retention.CheckMetadata(tx)
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDirectReferencesRefuseRealSchema9Writer(t *testing.T) {
	probe := os.Getenv("SENTRY_SCHEMA9_WRITER_PROBE")
	if probe == "" {
		t.Skip("supply actual schema-9 writer probe")
	}
	e, ids, m := referenceFixture(t, 1, false, false)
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
	if !ok || exit.ExitCode() != 42 || !strings.Contains(string(out), fmt.Sprintf("schema=9: unsupported catalog schema version %d", store.SchemaVersion)) {
		t.Fatalf("not an old-writer barrier: %s %v", out, err)
	}
	e.open()
	cfgM := m.Config()
	cfgM.Tombstones.LookupSeconds = 60
	m = terminalService(t, e, cfgM)
	if got := metadataSteps(t, m, 8); got.Tombstones != 1 || terminalPresent(t, e, ids[0]) {
		t.Fatalf("refusal altered lifecycle %+v", got)
	}
}
