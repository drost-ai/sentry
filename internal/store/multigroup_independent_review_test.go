package store

import (
	"bytes"
	"errors"
	"github.com/drost-ai/sentry/internal/catalog"
	"testing"
	"time"
)

type reviewMultiTrackingTx struct {
	catalog.Tx
	catalog.GroupTx
	catalog.BatchReader
	catalog.GroupBatchReader
	catalog.GroupOverlayReader
	inner       catalog.MultiGroupOverlayReader
	native      catalog.MultiGroupBatchReader
	nativeCalls *int
	calls       *int
}

func (t *reviewMultiTrackingTx) GetGroupsOverlayMany(bucket string, requests map[string][][]byte) (catalog.GroupOverlayBatch, error) {
	*t.calls++
	return t.inner.GetGroupsOverlayMany(bucket, requests)
}

func (t *reviewMultiTrackingTx) GetGroupsMany(bucket string, requests map[string][][]byte) (catalog.GroupOverlayBatch, error) {
	*t.calls++
	*t.nativeCalls++
	return t.native.GetGroupsMany(bucket, requests)
}

func TestReviewMultiOverlayDefaultOffGatesAllThreeStorePaths(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if s.MultiGroupPrefetchEnabled() {
		t.Fatal("new Store enabled optional path by default")
	}
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 8, 20, 0, 0, 0, time.UTC)
	s.clock = func() time.Time { return now }
	id := commitSensor(t, s, 1)
	now = now.Add(2 * time.Second)
	other := commitSensor(t, s, 2)
	ids := []string{id, other}
	for _, enabled := range []bool{false, true} {
		if enabled {
			s.EnableMultiGroupPrefetchExperiment()
		}
		if s.MultiGroupPrefetchEnabled() != enabled {
			t.Fatal("unexpected process flag")
		}
		calls := 0
		nativeCalls := 0
		if err := s.View(func(tx *Tx) error {
			raw := tx.btx
			inner, ok := raw.(catalog.MultiGroupOverlayReader)
			if !ok {
				t.Skip("optional PostgreSQL primitive")
			}
			tx.btx = &reviewMultiTrackingTx{Tx: raw, GroupTx: raw.(catalog.GroupTx), BatchReader: raw.(catalog.BatchReader), GroupBatchReader: raw.(catalog.GroupBatchReader), GroupOverlayReader: raw.(catalog.GroupOverlayReader), inner: inner, native: raw.(catalog.MultiGroupBatchReader), nativeCalls: &nativeCalls, calls: &calls}
			groups := map[string]string{}
			for _, key := range ids {
				g, err := tx.EvidenceGroupFor(key)
				if err != nil {
					return err
				}
				groups[key] = g.DerivedID()
			}
			tx.DiscardReadCache()
			hints := ArchivePlacements{History: tx.ArchivePlacementHistory(), Groups: groups}
			tx.PrefetchArchivePlacements(ids, hints)
			tx.Prefetch("custody", ids)
			if err := tx.groupPrefetch("custody", [][]byte{[]byte(id), []byte(other)}, map[string][]byte{}); err != nil {
				return err
			}
			return tx.err
		}); err != nil {
			t.Fatal(err)
		}
		want := 0
		if enabled {
			want = 3
		}
		if calls != want {
			t.Fatal("flag did not gate each Store integration path", enabled, calls, want)
		}
		wantNative := 0
		if enabled {
			wantNative = 1
		}
		if nativeCalls != wantNative {
			t.Fatal("record hints did not use the native-only branch", nativeCalls, wantNative)
		}
	}
}

func TestReviewMultiOverlaySwappedArchiveHintsStayGlobalAndRestoreInvalidates(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	s.EnableMultiGroupPrefetchExperiment()
	now := time.Date(2026, 11, 8, 20, 0, 0, 0, time.UTC)
	s.clock = func() time.Time { return now }
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	a := commitSensor(t, s, 1)
	now = now.Add(2 * time.Second)
	b := commitSensor(t, s, 2)
	groups := map[string]string{}
	envelopes := map[string][]byte{}
	var hints ArchivePlacements
	if err := s.View(func(tx *Tx) error {
		for _, id := range []string{a, b} {
			g, err := tx.EvidenceGroupFor(id)
			if err != nil {
				return err
			}
			groups[id] = g.DerivedID()
			v, err := tx.RecordEnvelope(id)
			if err != nil {
				return err
			}
			envelopes[id] = bytes.Clone(v)
		}
		hints = ArchivePlacements{History: tx.ArchivePlacementHistory(), Groups: map[string]string{a: groups[b], b: groups[a]}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if groups[a] == groups[b] {
		t.Fatal("fixture failed to make two native groups")
	}
	if err := s.View(func(tx *Tx) error {
		tx.PrefetchArchivePlacements([]string{a, b}, hints)
		for _, id := range []string{a, b} {
			facts, err := tx.RecordFacts(id)
			if err != nil {
				return err
			}
			if !facts.Found || facts.Group+"_d" != groups[id] {
				t.Fatal("wrong hint poisoned cached origin", id, facts, groups[id])
			}
			v, err := tx.RecordEnvelope(id)
			if err != nil {
				return err
			}
			if !bytes.Equal(v, envelopes[id]) {
				t.Fatal("wrong hint changed exact evidence bytes", id)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_multigroup_review"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		tx.PrefetchArchivePlacements([]string{a, b}, hints)
		for _, id := range []string{a, b} {
			if _, ok := tx.reads[bucketRecords][id]; ok {
				t.Fatal("discarded-history hints populated record cache")
			}
			v, err := tx.RecordEnvelope(id)
			if err != nil {
				return err
			}
			if !bytes.Equal(v, envelopes[id]) {
				t.Fatal("restore changed global fallback bytes")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewMultiOverlayOldSnapshotCannotReadReusedPhysicalGeneration(t *testing.T) {
	s := scopedStore(t)
	s.EnableMultiGroupPrefetchExperiment()
	if !s.scopedPhysical {
		t.Skip("actual PostgreSQL scoped physical collection")
	}
	entered := make(chan catalog.GroupState, 1)
	proceed := make(chan struct{})
	done := make(chan error, 1)
	release := closeOnce(proceed)
	defer release()
	go func() {
		done <- s.db.View(t.Context(), func(raw catalog.Tx) error {
			state, found, err := raw.(catalog.GroupTx).GroupState("reader_scope")
			if err != nil {
				return err
			}
			if !found {
				return catalog.ErrGroupMissing
			}
			entered <- state
			<-proceed
			got, err := raw.(catalog.MultiGroupOverlayReader).GetGroupsOverlayMany("sensor_index", map[string][][]byte{"reader_scope": {[]byte("key")}})
			if len(got.Values) != 0 || !errors.Is(err, errNativeSnapshotExpired) {
				t.Error("collected old generation returned data or absence", got, err)
			}
			return nil // backend's exact-resource refusal must survive ignored error
		})
	}()
	old := <-entered
	if err := s.Update(func(tx *Tx) error { return tx.RetireCatalogGroup(old.ID) }); err != nil {
		t.Fatal(err)
	}
	if err := s.PhysicalGroupDrop(t.Context(), old.ID, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	var fresh catalog.GroupState
	if err := s.Update(func(tx *Tx) error {
		if err := tx.CreateCatalogGroup(old.ID); err != nil {
			return err
		}
		end, err := tx.RouteGroup(old.ID, "sensor_index")
		if err != nil {
			return err
		}
		defer end()
		return tx.PutRaw("sensor_index", "key", []byte("replacement current bytes"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.db.View(t.Context(), func(raw catalog.Tx) error {
		var err error
		fresh, _, err = raw.(catalog.GroupTx).GroupState(old.ID)
		if err != nil {
			return err
		}
		if fresh.Slot != old.Slot || fresh.Generation <= old.Generation {
			t.Fatal("actual same-slot generation reuse missing", old, fresh)
		}
		got, err := raw.(catalog.MultiGroupOverlayReader).GetGroupsOverlayMany("sensor_index", map[string][][]byte{old.ID: {[]byte("key")}})
		if err == nil && string(got.Values["key"].Value) != "replacement current bytes" {
			t.Fatal("old fence blocked replacement generation", got)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	release()
	if err := <-done; !errors.Is(err, errNativeSnapshotExpired) {
		t.Fatal("ignored late multi-read refusal was not sticky", err)
	}
	s.nativeReaders.mu.Lock()
	n := len(s.nativeReaders.pins)
	s.nativeReaders.mu.Unlock()
	if n != 0 {
		t.Fatal("finished multi-reader leaked resource pins", n)
	}
}

func TestReviewMultiOverlayAuthoritativeMissingAndOrdinaryOverride(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	s.EnableMultiGroupPrefetchExperiment()
	defer s.Close()
	if err := s.EnableGroupedCatalog(2); err != nil {
		t.Fatal(err)
	}
	if _, ok := func() (catalog.MultiGroupOverlayReader, bool) {
		var r catalog.MultiGroupOverlayReader
		var ok bool
		_ = s.db.View(t.Context(), func(tx catalog.Tx) error { r, ok = tx.(catalog.MultiGroupOverlayReader); return nil })
		return r, ok
	}(); !ok {
		t.Skip("optional PostgreSQL reader")
	}
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		if err := g.CreateGroup("known_live"); err != nil {
			return err
		}
		for _, bucket := range []string{"custody", bucketEnvelopes} {
			if err := g.PutGroup("known_live", bucket, []byte("stable"), []byte("actual known value")); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"missing", "retired", "missing_override", "retired_override", "missing_envelope"} {
		t.Run(scenario, func(t *testing.T) {
			group := "never_created"
			bucket := "custody"
			override := scenario == "missing_override" || scenario == "retired_override"
			if scenario == "retired" || scenario == "retired_override" {
				group = "retired_origin"
				if err := s.Update(func(tx *Tx) error {
					g, err := tx.nativeGroups()
					if err != nil {
						return err
					}
					if _, found, err := g.GroupState(group); err != nil {
						return err
					} else if found {
						return nil
					}
					if err := g.CreateGroup(group); err != nil {
						return err
					}
					return g.RetireGroup(group)
				}); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "missing_envelope" {
				bucket = bucketEnvelopes
			}
			id := "key_" + scenario
			if override {
				if err := s.Update(func(tx *Tx) error { return tx.PutLegacyRaw(bucket, id, []byte{}) }); err != nil {
					t.Fatal(err)
				}
			}
			err := s.View(func(tx *Tx) error {
				tx.rememberGroup(bucket, id, group)
				tx.rememberGroup(bucket, "stable", "known_live")
				tx.Prefetch(bucket, []string{id, "stable"})
				v := tx.GetRaw(bucket, id)
				if override && (v == nil || !bytes.Equal(v, []byte{})) {
					t.Error("empty ordinary override hidden", v)
				}
				if !override && scenario != "missing_envelope" && tx.err == nil {
					t.Error("authoritative unavailable origin became cached absence")
				}
				return nil
			})
			if override || scenario == "missing_envelope" {
				if err != nil {
					t.Fatal("allowed override/envelope absence rejected", err)
				}
			} else {
				want := catalog.ErrGroupMissing
				if scenario == "retired" {
					want = catalog.ErrGroupRetired
				}
				if !errors.Is(err, want) {
					t.Fatal("wrong authoritative error", err)
				}
			}
			// Exercise the second integration's unavailable classifications too,
			// with >1 groups so the optional batch is actually selected.
			err = s.View(func(tx *Tx) error {
				tx.rememberGroup(bucket, id, group)
				tx.rememberGroup(bucket, "stable", "known_live")
				got := map[string][]byte{}
				err := tx.groupPrefetch(bucket, [][]byte{[]byte(id), []byte("stable")}, got)
				if err == nil && override && got[id] == nil {
					t.Error("groupPrefetch lost empty ordinary override")
				}
				return err
			})
			if override || scenario == "missing_envelope" {
				if err != nil {
					t.Fatal("groupPrefetch changed override/envelope semantics", err)
				}
			} else {
				want := catalog.ErrGroupMissing
				if scenario == "retired" {
					want = catalog.ErrGroupRetired
				}
				if !errors.Is(err, want) {
					t.Fatal("groupPrefetch hid authoritative unavailable origin", err)
				}
			}
		})
	}
}
