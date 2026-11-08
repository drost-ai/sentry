package q01bench

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestReviewMatureReadyFollowsActualGroupGuards(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "platform.key")
	if _, err := seal.GenerateKeyFile(key, "review"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-5 * time.Minute)
	s, err := store.Open(store.Options{Dir: filepath.Join(dir, "state"), KeyFile: key, Installation: testenv.Installation, Clock: func() time.Time { return now }, JournalLimits: store.JournalLimits{RetainSeconds: 600}, ProtectedConsumers: []string{"review-a", "review-b"}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(store.GroupRetention{BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 180, Slots: 32, MaxRecords: 100, MaxSources: 8, MaxProtectedRecords: 16, MaxProtectedBytes: 16 << 20}); err != nil {
		t.Fatal(err)
	}
	g := gen{cfg: genConfig{Installation: testenv.Installation, Target: testenv.Target}}
	var bindings []store.ProducerBinding
	var ids []string
	gid := ""
	for p := 0; p < 2; p++ {
		r := g.exec(p, now, "/bin/true", "")
		binding := store.ProducerBinding{Principal: "pr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Target: testenv.Target, Producer: r.Identity.Producer}
		bindings = append(bindings, binding)
		if err := s.Update(func(tx *store.Tx) error {
			return tx.PutSensorSource(contract.SensorSource{Format: contract.FormatSensorSource, Target: binding.Target, Producer: binding.Producer, Cluster: cluster, NodeUID: nodeUID(p), Kinds: []string{contract.SensorProcessExec}, Planes: []string{contract.PlaneProcess}, CreatedAt: now})
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.RegisterEpoch(binding, r.Identity.Epoch); err != nil {
			t.Fatal(err)
		}
		result, err := s.CommitSensorRecords(binding, []*contract.SensorRecord{&r}, nil)
		if err != nil || len(result) != 1 || result[0].Err != nil {
			t.Fatal(err, result)
		}
		ids = append(ids, result[0].Receipt.EvidenceID)
		if err := s.View(func(tx *store.Tx) error {
			x, err := tx.EvidenceGroupFor(ids[p])
			if err != nil {
				return err
			}
			if p == 0 {
				gid = x.ID
			} else if x.ID != gid || len(x.Sources) != 2 {
				t.Fatal("fixture lacks a shared two-source group", x)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(11 * time.Second)
	for range 2 {
		if err := s.Update(func(tx *store.Tx) error { return tx.SealEvidenceGroup(gid) }); err != nil {
			t.Fatal(err)
		}
	}
	now = time.Now().UTC()
	b := bench{env: &testenv.Env{Platform: &platform.Platform{Store: s}}, cfg: config{RetentionSeconds: 60}}
	check := func(raw, derived uint64) {
		t.Helper()
		d, err := b.matureDebtSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		if d.RawReady != raw || d.DerivedReady != derived {
			t.Fatalf("ready=%d/%d, expected=%d/%d: %+v", d.RawReady, d.DerivedReady, raw, derived, d)
		}
	}
	check(0, 0) // both protected consumers are behind.
	var through uint64
	if err := s.Update(func(tx *store.Tx) error {
		x, err := tx.EvidenceGroup(gid)
		if err != nil {
			return err
		}
		if x.SealedAt == nil || x.Count != 2 {
			t.Fatal("fixture not sealed", x)
		}
		through = x.JournalThrough
		return tx.SetCheckpoint("review-a", through)
	}); err != nil {
		t.Fatal(err)
	}
	check(0, 0) // one consumer still blocks the group.
	if err := s.Update(func(tx *store.Tx) error { return tx.SetCheckpoint("review-b", through) }); err != nil {
		t.Fatal(err)
	}
	check(2, 0) // raw can retire, both sources remain unsettled.
	if err := s.Update(func(tx *store.Tx) error { return tx.GroupCustodyTransition(ids[0], false, true) }); err != nil {
		t.Fatal(err)
	}
	check(0, 0)
	if err := s.Update(func(tx *store.Tx) error { return tx.GroupCustodyTransition(ids[0], true, false) }); err != nil {
		t.Fatal(err)
	}
	for p, binding := range bindings {
		if _, err := s.Settle(binding, contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: epoch, SettledThrough: 1, RestoreIncarnation: s.Incarnation(), IdempotencyKey: "review-settlement"}); err != nil {
			t.Fatal(err)
		}
		if p == 0 {
			check(2, 0)
		}
	}
	check(2, 2)
	if err := s.Update(func(tx *store.Tx) error { return tx.ProtectGroupEvidence(ids[0], "hold", "review-owner", true) }); err != nil {
		t.Fatal(err)
	}
	check(0, 0) // exclude the whole group, even its unprotected member.
	if err := s.Update(func(tx *store.Tx) error { return tx.ReleaseGroupEvidence(ids[0], "hold", "review-owner") }); err != nil {
		t.Fatal(err)
	}
	check(2, 2)
	if err := s.Update(func(tx *store.Tx) error {
		r, err := tx.RetireEvidenceGroup(gid, func(*store.Tx) error { return nil })
		if err == nil && (r.Raw != 2 || r.Derived != 2) {
			t.Fatal("ready disagreed with actual retirement", r)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	d, err := b.matureDebtSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if d.RawReady != 0 || d.DerivedReady != 0 || d.RawDue != 0 || d.DerivedDue != 0 || d.RawPhysicalPending != 2 || d.DerivedPhysicalPending != 2 {
		t.Fatal("retired/physical-pending distinction lost", d)
	}
}

