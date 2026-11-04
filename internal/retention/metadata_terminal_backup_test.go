package retention_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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

func TestTerminalRetirementBackupRestoresBothSidesOfTransition(t *testing.T) {
	e, ids := terminalFixture(t, 1, true)
	m := terminalService(t, e, terminalConfig())
	metadataSteps(t, m, 6)
	e.advance(181 * time.Second)
	for _, after := range []bool{false, true} {
		t.Run(map[bool]string{false: "before", true: "after"}[after], func(t *testing.T) {
			if after {
				if st := metadataSteps(t, m, 8); st.DirectRetired != 1 {
					t.Fatalf("retirement %+v", st)
				}
			}
			dir := filepath.Join(t.TempDir(), "backup")
			if _, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: e.st, Validate: retention.CheckMetadata}, dir); err != nil {
				t.Fatal(err)
			}
			dst := filepath.Join(t.TempDir(), "restored")
			if err := os.Mkdir(dst, 0o700); err != nil {
				t.Fatal(err)
			}
			bc, err := boltcat.Open(filepath.Join(dst, "catalog.db"))
			if err != nil {
				t.Fatal(err)
			}
			_, restored, _, err := migrate.RestoreCopy(ctx, dir, migrate.Destination{Backend: bc, StateDir: dst, Discard: func(context.Context) error { return nil }, Open: func() (*store.Store, error) {
				return store.Open(store.Options{Dir: dst, KeyFile: e.keyFile, Installation: inst, Catalog: bc, Clock: e.now})
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer restored.Close()
			if err := restored.Update(func(tx *store.Tx) error {
				_, err := tx.BeginRestoreGeneration(store.RestorePoint{RestoreID: contract.NewID("mg")})
				return err
			}); err != nil {
				t.Fatal(err)
			}
			rm, err := retention.NewMetadata(restored, terminalConfig(), []retention.ReferenceIndexer{{Name: "actions", Bucket: "actions", Index: action.IndexMetadataReferences}, {Name: "assessments", Bucket: assessments.Bucket, Index: assessments.IndexMetadataReferences}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := restored.View(func(tx *store.Tx) error {
				r, err := tx.MetadataRecord(ids[0])
				if r.Found == after {
					t.Fatal("snapshot crossed the retirement boundary")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			st, err := rm.Stats()
			if err != nil {
				t.Fatal(err)
			}
			if (st.DirectRetired == 1) != after {
				t.Fatalf("counter crossed backup boundary %+v", st)
			}
			if !after {
				st = metadataSteps(t, rm, 8)
				if st.DirectRetired != 1 {
					t.Fatal("restored pre-retirement state cannot progress")
				}
			}
			if err := restored.View(retention.CheckMetadata); err != nil {
				t.Fatal(err)
			}
			rec := record(e.binding, e.epoch, 1, e.now(), "/different", []byte("changed"))
			_, err = restored.CommitRecord(e.binding, rec, func(*store.Tx, *contract.ProducerRecord, string) (contract.Observation, error) {
				return contract.Observation{}, nil
			})
			var api *contract.APIError
			if !errors.As(err, &api) || api.Code != contract.ErrReplayBelowFloor {
				t.Fatalf("restore reopened retired identity: %v", err)
			}
		})
	}
}
