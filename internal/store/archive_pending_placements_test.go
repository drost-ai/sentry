package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
)

type pendingPlacementBackend struct {
	catalog.Backend
	forbid bool
	global *int
}

func TestPendingPlacementWrongNativeQueueLocationFallsBackGlobally(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	key := TimeKey(time.Now().UTC()) + "\x00" + id
	if err := s.Update(func(tx *Tx) error {
		const decoy = "eg_000000000000dddd_d"
		if err := tx.CreateCatalogGroup(decoy); err != nil {
			return err
		}
		restore, err := tx.RouteGroup(decoy, "custody_pending")
		if err != nil {
			return err
		}
		defer restore()
		return tx.PutRaw("custody_pending", key, []byte{1, 7})
	}); err != nil {
		t.Fatal(err)
	}
	original := s.db
	global := 0
	s.db = pendingPlacementBackend{Backend: original, global: &global}
	defer func() { s.db = original }()
	if err := s.View(func(tx *Tx) error {
		if err := tx.ForEach("custody_pending", "", "", func(string, []byte) error { return nil }); err != nil {
			return err
		}
		tx.PrefetchArchivePendingFacts([]string{key})
		facts, err := tx.RecordFacts(id)
		if !facts.Found || facts.Group == "" {
			t.Fatal("queue placement was treated as proof of absence", facts)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if global == 0 {
		t.Fatal("wrong positive queue placement did not fall back")
	}
}

func TestPendingPlacementRejectsMalformedKeys(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	for _, key := range []string{"", "short", "not-a-time-value!\x00" + layoutSensorRecord(1).Identity.EvidenceID(), TimeKey(time.Now()) + "\x00invalid-id"} {
		if err := s.View(func(tx *Tx) error {
			tx.PrefetchArchivePendingFacts([]string{key})
			return nil
		}); !errors.Is(err, ErrIntegrity) {
			t.Fatal("malformed key accepted", key, err)
		}
	}
}

type pendingPlacementTx struct {
	catalog.Tx
	catalog.GroupTx
	catalog.GroupBatchReader
	forbid bool
	global *int
}

type pendingPlacementBatchTx struct {
	pendingPlacementTx
	catalog.BatchReader
	catalog.GroupOverlayReader
}

func (b pendingPlacementBackend) View(ctx context.Context, fn func(catalog.Tx) error) error {
	return b.Backend.View(ctx, func(tx catalog.Tx) error {
		base := pendingPlacementTx{Tx: tx, GroupTx: tx.(catalog.GroupTx), GroupBatchReader: tx.(catalog.GroupBatchReader), forbid: b.forbid, global: b.global}
		br, batch := tx.(catalog.BatchReader)
		overlay, combined := tx.(catalog.GroupOverlayReader)
		if batch && combined {
			return fn(pendingPlacementBatchTx{pendingPlacementTx: base, BatchReader: br, GroupOverlayReader: overlay})
		}
		return fn(base)
	})
}
func (t pendingPlacementTx) GetGroupedMany(bucket string, keys [][]byte) (map[string]catalog.GroupValue, error) {
	if bucket == bucketRecords || bucket == "custody" {
		*t.global++
		if t.forbid {
			return nil, fmt.Errorf("known pending placement fell back to all groups")
		}
	}
	return t.GroupTx.GetGroupedMany(bucket, keys)
}
func (t pendingPlacementTx) GetGrouped(bucket string, key []byte) (catalog.GroupValue, bool, error) {
	rows, err := t.GetGroupedMany(bucket, [][]byte{key})
	row, found := rows[string(key)]
	return row, found, err
}

func pendingPlacementFixture(t *testing.T, s *Store, id string) string {
	t.Helper()
	key := TimeKey(time.Now().UTC()) + "\x00" + id
	if err := s.Update(func(tx *Tx) error {
		if err := tx.PutRelatedRaw("custody", id, bucketRecords, id, []byte("pending custody")); err != nil {
			return err
		}
		return tx.PutRelatedRaw("custody_pending", key, bucketRecords, id, []byte{1, 7})
	}); err != nil {
		t.Fatal(err)
	}
	return key
}

func TestPendingScanRoutesKnownRecordAndCustodyWithoutGlobalProbes(t *testing.T) {
	for _, groups := range []int{8, 128} {
		t.Run(fmt.Sprint(groups), func(t *testing.T) {
			e := newEnv(t)
			s := e.open(t, nil)
			defer s.Close()
			cfg := testGroupRetention()
			cfg.Slots = 256
			if err := s.ConfigureEvidenceGroups(cfg); err != nil {
				t.Fatal(err)
			}
			id := commitSensor(t, s, 1)
			key := pendingPlacementFixture(t, s, id)
			if err := s.Update(func(tx *Tx) error {
				for i := range groups {
					group := fmt.Sprintf("unrelated_%04d", i)
					if err := tx.CreateCatalogGroup(group); err != nil {
						return err
					}
					restore, err := tx.RouteGroup(group, bucketRecords, "custody")
					if err != nil {
						return err
					}
					for _, bucket := range []string{bucketRecords, "custody"} {
						if err := tx.PutRaw(bucket, group, []byte("unrelated placement")); err != nil {
							restore()
							return err
						}
					}
					restore()
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			original := s.db
			global := 0
			s.db = pendingPlacementBackend{Backend: original, forbid: true, global: &global}
			defer func() { s.db = original }()
			if err := s.View(func(tx *Tx) error {
				if err := tx.ForEach("custody_pending", "", "", func(string, []byte) error { return nil }); err != nil {
					return err
				}
				tx.PrefetchArchivePendingFacts([]string{key})
				tx.Prefetch("custody", []string{id})
				facts, err := tx.RecordFacts(id)
				if !facts.Found || facts.Group == "" || string(tx.GetRaw("custody", id)) != "pending custody" {
					t.Fatal("snapshot placement lost evidence or custody", facts)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if global != 0 {
				t.Fatal("known path still fanned out", global)
			}
		})
	}
}

func TestPendingPlacementNeedsActualScanAndKeepsLegacyOverride(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	key := pendingPlacementFixture(t, s, id)
	original := s.db
	global := 0
	s.db = pendingPlacementBackend{Backend: original, global: &global}
	if err := s.View(func(tx *Tx) error {
		tx.PrefetchArchivePendingFacts([]string{key})
		f, err := tx.RecordFacts(id)
		if !f.Found {
			t.Fatal("unknown placement lost existing evidence")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if global == 0 {
		t.Fatal("caller supplied a key without a scan and bypassed global lookup")
	}
	s.db = original
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		if err := tx.ProtectGroupEvidence(id, "hold", "pending-placement", true); err != nil {
			return err
		}
		var x GroupException
		if _, err := tx.Get(groupExceptions, g.ID+"\x00"+id, &x); err != nil {
			return err
		}
		return tx.copyGroupException(g, x)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		if err := tx.ForEach("custody_pending", "", "", func(string, []byte) error { return nil }); err != nil {
			return err
		}
		tx.PrefetchArchivePendingFacts([]string{key})
		facts, err := tx.RecordFacts(id)
		if !facts.Found || facts.Group != "" {
			t.Fatal("pending native hint hid extracted legacy exception", facts)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
