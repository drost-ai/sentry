package q01bench

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

// No platform/background workers run here. The real Store APIs construct the
// authenticated partition, retirement and settlement that the census observes.
type nativeCensusFixture struct {
	s       *store.Store
	b       *bench
	now     time.Time
	group   string
	ids     []string
	binding store.ProducerBinding
	claim   *store.PreparedCustodyClaim
}

func newNativeCensusFixture(t *testing.T) *nativeCensusFixture {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "platform.key")
	if _, err := seal.GenerateKeyFile(key, "native-census"); err != nil {
		t.Fatal(err)
	}
	f := &nativeCensusFixture{now: time.Now().UTC().Add(-5 * time.Minute)}
	var backend catalog.Backend
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
		db := pgtest.Shared(t).NewDatabase(t)
		const schema = "native_census"
		if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: schema, RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
		var err error
		backend, err = pgcat.Open(context.Background(), pgcat.Options{DSN: db.RuntimeDSN, Schema: schema, AllowInsecureLocal: true})
		if err != nil {
			t.Fatal(err)
		}
	}
	var err error
	f.s, err = store.Open(store.Options{Dir: filepath.Join(dir, "state"), KeyFile: key, Catalog: backend, Installation: testenv.Installation, Clock: func() time.Time { return f.now }, JournalLimits: store.JournalLimits{RetainSeconds: 600}, ProtectedConsumers: []string{"native-census"}})
	if err != nil {
		if backend != nil {
			backend.Close()
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.s.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := f.s.ConfigureEvidenceGroups(store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: "standard", BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 120, JournalSeconds: 600, HistorySeconds: 180, Slots: 64, MaxRecords: 100, MaxSources: 8, MaxProtectedRecords: 16, MaxProtectedBytes: 16 << 20}); err != nil {
		t.Fatal(err)
	}
	g := gen{cfg: genConfig{Installation: testenv.Installation, Target: testenv.Target}}
	var records []*contract.SensorRecord
	for range 3 {
		r := g.exec(0, f.now, "/bin/true", "")
		records = append(records, &r)
	}
	f.binding = store.ProducerBinding{Principal: "pr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Target: testenv.Target, Producer: records[0].Identity.Producer}
	if err := f.s.Update(func(tx *store.Tx) error {
		return tx.PutSensorSource(contract.SensorSource{Format: contract.FormatSensorSource, Target: f.binding.Target, Producer: f.binding.Producer, Cluster: cluster, NodeUID: nodeUID(0), Kinds: []string{contract.SensorProcessExec}, Planes: []string{contract.PlaneProcess}, CreatedAt: f.now})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.RegisterEpoch(f.binding, records[0].Identity.Epoch); err != nil {
		t.Fatal(err)
	}
	results, err := f.s.CommitSensorRecords(f.binding, records, nil)
	if err != nil || len(results) != 3 {
		t.Fatal("native admission failed", err, results)
	}
	for _, result := range results {
		if result.Err != nil {
			t.Fatal(result.Err)
		}
		f.ids = append(f.ids, result.Receipt.EvidenceID)
	}
	if err := f.s.View(func(tx *store.Tx) error {
		group, err := tx.EvidenceGroupFor(f.ids[0])
		if err == nil && (group == nil || group.Count != 3 || !group.SealedCustody()) {
			t.Fatal("fixture is not one three-member native group", group)
		}
		if group != nil {
			f.group = group.ID
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(11 * time.Second)
	for range 2 {
		if err := f.s.Update(func(tx *store.Tx) error { return tx.SealEvidenceGroup(f.group) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.s.SealGroupCustody(context.Background(), f.group); err != nil {
		t.Fatal(err)
	}
	f.claim, err = f.s.PrepareCustodyClaim(context.Background(), f.group, contract.NewID("sg"), 3)
	if err != nil || f.claim == nil || len(f.claim.Members()) != 3 {
		t.Fatal("fixture claim failed", err, f.claim)
	}
	if err := f.s.Update(func(tx *store.Tx) error { return tx.ApplyCustodyClaim(f.claim, func(*store.Tx) error { return nil }) }); err != nil {
		t.Fatal(err)
	}
	f.b = &bench{env: &testenv.Env{Platform: &platform.Platform{Store: f.s}}, cfg: config{RetentionSeconds: 60}}
	return f
}

func (f *nativeCensusFixture) settle(t *testing.T) {
	t.Helper()
	if _, err := f.s.Settle(f.binding, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: epoch, SettledThrough: 3, RestoreIncarnation: f.s.Incarnation(), IdempotencyKey: "native-census-settled"}); err != nil {
		t.Fatal(err)
	}
}

func (f *nativeCensusFixture) retireRaw(t *testing.T, deferred string) {
	t.Helper()
	f.now = time.Now().UTC()
	if err := f.s.Update(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroup(f.group)
		if err != nil {
			return err
		}
		if err := tx.SetCheckpoint("native-census", g.JournalThrough); err != nil {
			return err
		}
		out, err := tx.RetireEvidenceGroup(f.group, func(*store.Tx) error { return nil })
		if err == nil && (out.Raw != 3 || out.Derived != 0 || out.Deferred != deferred) {
			t.Fatal("fixture did not preserve the actual derived-retirement barrier", out)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func (f *nativeCensusFixture) commit(t *testing.T) {
	t.Helper()
	// This storage-primitive fixture supplies synthetic exact-version proof.
	// It proves census classification, not external object verification.
	proof := store.CustodyObjectProof{Segment: f.claim.Reference().Segment, ObjectVersion: "object-v1", ObjectSHA256: strings.Repeat("a", 64), ManifestVersion: "manifest-v1", ManifestSHA256: strings.Repeat("b", 64)}
	p, err := f.s.PrepareCustodyPublication(context.Background(), proof, []store.CustodyClaimReference{f.claim.Reference()})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.Update(func(tx *store.Tx) error {
		return tx.PublishNativeCustody(p, func(*store.Tx, store.CustodyObjectProof) error { return nil }, func(_ *store.Tx, _ time.Time, emit store.NativeCustodyFrameWriter) error { return emit(f.group, f.ids) })
	}); err != nil {
		t.Fatal(err)
	}
}

func TestMatureCensusRawRetiredNativeUnfinishedIsNotDerivedReady(t *testing.T) {
	f := newNativeCensusFixture(t)
	for _, id := range f.ids {
		if err := f.s.Update(func(tx *store.Tx) error {
			done, err := tx.MaterializeNativeCustody(id, func(tx *store.Tx, prior store.NativeCustody) error { return tx.PutLegacy("custody", id, prior) })
			if err == nil && !done {
				t.Fatal("fixture did not materialize an assigned native member")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	f.settle(t)
	f.retireRaw(t, "unfinished_claim")
	if err := f.s.CollectEvidenceGroup(context.Background(), f.group, true, func(*store.Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := f.s.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroup(f.group)
		if err == nil && (g.RawRetiredAt == nil || !g.RawCollected || g.DerivedRetiredAt != nil || g.Exceptions != 0 || g.PendingCustody != 0) {
			t.Fatal("fixture lost the raw-retired, owner-free unfinished state", g)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	d, err := f.b.matureDebtSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if d.RawReady != 0 || d.DerivedReady != 0 || d.DerivedDue != 3 {
		t.Fatal("unfinished all-excluded proof became derived reserve stock", d)
	}
}

func TestMatureCensusRawRetiredNativeCommittedRemainsDerivedReady(t *testing.T) {
	f := newNativeCensusFixture(t)
	f.commit(t)
	f.retireRaw(t, "unsettled_source")
	f.settle(t)
	d, err := f.b.matureDebtSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if d.RawReady != 0 || d.DerivedReady != 3 || d.DerivedDue != 3 {
		t.Fatal("fully committed raw-retired stock lost derived eligibility", d)
	}
}

func TestMatureCensusRawRetiredNativeProofFailsClosed(t *testing.T) {
	for _, fault := range []string{"missing-head", "missing-coverage", "corrupt-coverage"} {
		t.Run(fault, func(t *testing.T) {
			f := newNativeCensusFixture(t)
			f.commit(t)
			f.retireRaw(t, "unsettled_source")
			f.settle(t)
			if err := f.s.Update(func(tx *store.Tx) error {
				bucket, key := "group_custody_coverage", "state/"+f.group
				if fault == "missing-head" {
					bucket, key = "group_custody_seals", "head/"+f.group
				}
				restore, err := tx.RouteGroup(f.group+"_d", bucket)
				if err != nil {
					return err
				}
				defer restore()
				if fault != "corrupt-coverage" {
					return tx.Delete(bucket, key)
				}
				var state map[string]json.RawMessage
				found, err := tx.Get(bucket, key, &state)
				if err != nil {
					return err
				}
				if !found {
					t.Fatal("fixture has no authenticated coverage to corrupt")
				}
				state["mac"] = json.RawMessage(`"` + strings.Repeat("0", 64) + `"`)
				return tx.Put(bucket, key, state)
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := f.b.matureDebtSnapshot(); !errors.Is(err, store.ErrIntegrity) {
				t.Fatal("missing/corrupt native proof granted a ready census", err)
			}
		})
	}
}
