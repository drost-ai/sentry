package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

func transitionRestoreConfig(t *testing.T, f *sensorFixture) string {
	t.Helper()
	e := f.env
	cfg := *e.PlatformCfg
	cfg.Listen = e.PlatformAddr
	cfg.StateDir = "restored-transition"
	if cfg.Catalog != nil && cfg.Catalog.Backend == "postgresql" {
		db := pgtest.Shared(t).NewDatabase(t)
		if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_transition", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(e.Dir, "secrets/transition.dsn"), []byte(db.RuntimeDSN), 0600); err != nil {
			t.Fatal(err)
		}
		old := cfg.Catalog.PostgreSQL
		cfg.Catalog = &platform.CatalogConfig{Backend: "postgresql", PostgreSQL: &platform.PostgreSQLConfig{DSNFile: "secrets/transition.dsn", Schema: "sentry_transition", AllowInsecureLocal: true, ExperimentalWriterLanes: old.ExperimentalWriterLanes, ExperimentalIngestPriority: old.ExperimentalIngestPriority}}
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(e.Dir, "transition-restore.json")
	if err := os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGroupedBackupRestoresIncompleteCopyAndPhysicalTransitions(t *testing.T) {
	for _, stage := range []string{"sealed", "uploaded", "logical"} {
		t.Run(stage, func(t *testing.T) {
			var pause, blockPhysical atomic.Bool
			opts := testenv.Options{StoreFaults: &store.Faults{BeforeGroupPhysical: func(group string) error {
				if blockPhysical.Load() && strings.HasPrefix(group, "eg_") {
					return errors.New("pause before native physical effect")
				}
				return nil
			}}, GroupRetention: &store.GroupRetention{BucketSeconds: 1, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 10, HistorySeconds: 60, Slots: 256, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}, Archive: "local", ArchiveTune: func(a *platform.ArchiveConfig) { a.ExperimentalIndexedWork = true; a.SegmentMaxAgeSeconds = 1 }, SetupPlatform: func(p *platform.Platform) {
				p.Archive.Archiver.Faults = &archive.Faults{AfterSeal: func() error {
					if pause.Load() && stage == "sealed" {
						return errors.New("pause sealed copy before upload")
					}
					return nil
				}, BeforeCommit: func() error {
					if pause.Load() && stage == "uploaded" {
						return errors.New("pause uploaded copy before publication")
					}
					return nil
				}}
			}}
			f := newSensorFixtureWithOptions(t, opts)
			ctx := context.Background()
			admin := f.env.AdminClient()
			var issued contract.IssuedCredential
			if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "transition-custodian", Role: contract.RoleCustodian}, &issued); err != nil {
				t.Fatal(err)
			}
			if err := admin.Do(ctx, "POST", "/v1/admin/grants", contract.GrantSpec{Principal: issued.Principal.PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{contract.CapRetentionAdminister, contract.CapEvidenceHold}, Constraints: constraints()}, nil); err != nil {
				t.Fatal(err)
			}
			if err := admin.Do(ctx, "POST", "/v1/admin/grants", contract.GrantSpec{Principal: f.env.Principals["defender"].PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{contract.CapRawRead}, Constraints: constraints()}, nil); err != nil {
				t.Fatal(err)
			}
			custodian := apiclient.New(f.env.PlatformURL(), issued.Token, nil)
			var scope contract.RetentionScope
			if err := custodian.Do(ctx, "GET", "/v1/retention/scope?target="+testenv.Target, nil, &scope); err != nil {
				t.Fatal(err)
			}
			var plan contract.RetentionPlan
			if err := custodian.Do(ctx, "POST", "/v1/retention/plans", contract.RetentionPlanRequest{Policy: contract.RetentionPolicySpec{Format: contract.FormatRetentionPolicy, Target: testenv.Target, Enabled: true, RawSeconds: 60, DerivedSeconds: 60, Scope: scope}}, &plan); err != nil {
				t.Fatal(err)
			}
			if err := custodian.Do(ctx, "PUT", "/v1/retention/policies/"+testenv.Target, contract.ApplyRetentionRequest{PlanID: plan.PlanID, Reason: "transition recovery"}, nil); err != nil {
				t.Fatal(err)
			}
			argument := []byte("held-backup\x00\xff")
			records := []contract.SensorRecord{f.exec("restore-ordinary", []byte("ordinary")), f.exec("restore-held", argument)}
			batch := f.commit(records...)
			for _, r := range batch.Results {
				if r.Status != contract.BatchCommitted {
					t.Fatal(r)
				}
			}
			ordinary, held := batch.Results[0].EvidenceID, batch.Results[1].EvidenceID
			var hold contract.Hold
			if err := custodian.Do(ctx, "POST", "/v1/holds", contract.HoldRequest{Target: testenv.Target, EvidenceIDs: []string{held}, Reason: "raw bytes across restore", IdempotencyKey: "transition-hold"}, &hold); err != nil {
				t.Fatal(err)
			}
			if err := f.sensor.Do(ctx, "POST", "/v1/sensor-producer/settlements", contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: sensorEpoch, SettledThrough: 2, IdempotencyKey: "transition-settle", RestoreIncarnation: f.env.Store().Incarnation()}, nil); err != nil {
				t.Fatal(err)
			}
			var gid, original string
			f.advance(2 * time.Second)
			f.env.WaitFor("original proof and committed group anchor", 20*time.Second, func() bool {
				f.advance(100 * time.Millisecond)
				ready := false
				_ = f.env.Store().View(func(tx *store.Tx) error {
					g, err := tx.EvidenceGroupFor(held)
					if err != nil || g == nil {
						return err
					}
					gid = g.ID
					c, err := archive.GetCustody(tx, held)
					if err != nil {
						return err
					}
					ready = g.SealedAt != nil && g.PendingCustody == 0 && c != nil && c.State == contract.ArchiveCommitted
					if ready {
						original = c.SegmentID
					}
					return nil
				})
				return ready
			})
			if stage == "logical" {
				blockPhysical.Store(true)
			} else {
				pause.Store(true)
			}
			f.advance(65 * time.Second)
			var replacement string
			f.env.WaitFor("requested incomplete transition", 20*time.Second, func() bool {
				f.advance(100 * time.Millisecond)
				ready := false
				_ = f.env.Store().View(func(tx *store.Tx) error {
					g, err := tx.EvidenceGroup(gid)
					if err != nil || g == nil {
						return err
					}
					c, err := archive.GetCustody(tx, held)
					if err != nil || c == nil {
						return err
					}
					if stage == "logical" {
						replacement = c.SegmentID
						ready = g.RawRetiredAt != nil && g.DerivedRetiredAt != nil && !g.RawCollected && !g.DerivedCollected && c.SegmentID != original
						return nil
					}
					if c.ReplacementSegment == "" {
						return nil
					}
					replacement = c.ReplacementSegment
					copy, err := archive.GetSegment(tx, replacement)
					if err != nil {
						return err
					}
					want := archive.StateSealed
					if stage == "uploaded" {
						want = archive.StateUploaded
					}
					ready = copy != nil && copy.State == want && c.SegmentID == original && c.State == contract.ArchiveCommitted && g.RawRetiredAt == nil
					return nil
				})
				return ready
			})
			var manifest contract.BackupManifest
			if err := admin.Do(ctx, "POST", "/v1/admin/backups", contract.BackupRequest{Reason: "incomplete " + stage + " transition"}, &manifest); err != nil {
				t.Fatal(err)
			}
			f.env.StopPlatform()
			path := transitionRestoreConfig(t, f)
			if rep, err := platform.Restore(ctx, manifest.Directory, path); err != nil || rep.Result != "restored" {
				t.Fatal(rep, err)
			}
			cfg, err := platform.LoadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			if stage == "sealed" {
				if _, err := os.Stat(filepath.Join(cfg.Path(cfg.StateDir), "archive-staging", replacement+".dsa")); !os.IsNotExist(err) {
					t.Fatal("restore unexpectedly copied disposable archive staging", err)
				}
			}
			cfg.Clock = f.now
			f.env.PlatformCfg = cfg
			pause.Store(false)
			blockPhysical.Store(false)
			f.env.StartPlatform()
			f.env.WaitFor("restored proof and physical retirement", 20*time.Second, func() bool {
				f.advance(100 * time.Millisecond)
				ready := false
				_ = f.env.Store().View(func(tx *store.Tx) error {
					g, err := tx.EvidenceGroup(gid)
					if err != nil {
						return err
					}
					c, err := archive.GetCustody(tx, held)
					if err != nil {
						return err
					}
					ready = g != nil && g.RawCollected && g.DerivedCollected && c != nil && c.State == contract.ArchiveCommitted && c.SegmentID == replacement && c.ReplacementSegment == ""
					return nil
				})
				return ready
			})
			if err := f.env.Store().EvictLocal(held, func(tx *store.Tx) error {
				c, err := archive.GetCustody(tx, held)
				if err != nil {
					return err
				}
				if c == nil || c.SegmentID != replacement {
					return store.ErrIntegrity
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			var raw contract.SensorRawEvidence
			if err := f.env.Client("defender").Do(ctx, "POST", "/v1/sensor/evidence/"+held+"/access", contract.RawAccessRequest{Reason: "restored protected cold read"}, &raw); err != nil || !raw.Verified || raw.Record.Exec == nil || !bytes.Equal(raw.Record.Exec.Argv, argument) {
				t.Fatal(raw, err)
			}
			if err := f.env.Client("defender").Do(ctx, "POST", "/v1/sensor/evidence/"+ordinary+"/access", contract.RawAccessRequest{Reason: "expired ordinary group"}, nil); apiCode(err) != contract.ErrNotFound {
				t.Fatal("ordinary evidence resurrected", err)
			}
			var restoredHold contract.Hold
			if err := custodian.Do(ctx, "GET", "/v1/holds/"+hold.HoldID, nil, &restoredHold); err != nil || restoredHold.HoldID != hold.HoldID {
				t.Fatal(restoredHold, err)
			}
			t.Logf("%s transition restored; group %s, replacement %s, hold %s unchanged", stage, gid, replacement, hold.HoldID)
		})
	}
}
