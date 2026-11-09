package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
)

func TestReviewSummaryBorrowedOldVersionAndRollback(t *testing.T) {
	s, ids := summaryBatchFixture(t, 3)
	if err := s.Update(func(tx *Tx) error {
		return tx.WithGroupSummaryBatch(func() error {
			g, err := tx.EvidenceGroupFor(ids[0])
			if err != nil {
				return err
			}
			raw := tx.GetRaw(evidenceGroups, g.ID)
			if _, err := tx.EvidenceGroup(g.ID); err != nil {
				return err
			}
			point := tx.Savepoint()
			if err := tx.GroupCustodyTransition(ids[0], false, true); err != nil {
				return err
			}
			at := bytes.Index(raw, []byte(`"pending_custody":0`))
			if at < 0 {
				t.Fatal("missing original raw count")
			}
			raw[at+len(`"pending_custody":`)] = '2'
			current, err := tx.EvidenceGroup(g.ID)
			if err != nil {
				return err
			}
			if current.PendingCustody != 1 {
				t.Fatal("stale borrowed version changed later logical write", current.PendingCustody)
			}
			tx.RollbackTo(point)
			current, err = tx.EvidenceGroup(g.ID)
			if err != nil {
				return err
			}
			if current.PendingCustody != 2 {
				t.Fatal("rollback did not restore the now-current borrowed version", current.PendingCustody)
			}
			return tx.GroupCustodyTransition(ids[1], false, true)
		})
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewSummaryBoundSpillCapacityAndAccounting(t *testing.T) {
	s, _ := summaryBatchFixture(t, 1)
	if err := s.Update(func(tx *Tx) error {
		return tx.WithGroupSummaryBatch(func() error {
			initialFree, err := tx.freeGroupSlots()
			if err != nil {
				return err
			}
			for i := 0; i < 70; i++ {
				g := &EvidenceGroup{ID: fmt.Sprintf("eg_%016x", i+256), Target: layoutSensor.Target, Kind: "review", Revision: 1, OpenedAt: s.Now(), Sources: map[string]GroupSource{}}
				if err := tx.newGroupIdentity(g); err != nil {
					return err
				}
				if err := tx.CreateCatalogGroup(g.RawID()); err != nil {
					return err
				}
				if err := tx.CreateCatalogGroup(g.DerivedID()); err != nil {
					return err
				}
				for _, where := range []struct{ id, bucket string }{{g.RawID(), bucketEnvelopes}, {g.DerivedID(), bucketSensorIndex}} {
					restore, err := tx.RouteGroup(where.id, where.bucket)
					if err != nil {
						return err
					}
					err = tx.PutRaw(where.bucket, "review", []byte("opaque"))
					restore()
					if err != nil {
						return err
					}
				}
				if err := tx.putEvidenceGroup(g); err != nil {
					return err
				}
				free, err := tx.freeGroupSlots()
				if err != nil {
					return err
				}
				if free != initialFree-2*(i+1) {
					t.Fatal("pending summary invisible to capacity", i, free, initialFree)
				}
				if len(tx.groupSummaries.rows) > maxBufferedGroupSummaries {
					t.Fatal("buffer exceeds group bound", len(tx.groupSummaries.rows))
				}
			}
			if tx.WritesIn(evidenceGroups) != 70 || tx.PutsIn(evidenceGroups) != 70 {
				t.Fatal("wrong summary accounting")
			}
			measured := tx.writeBytes()
			expected := 0
			writes := 0
			for bucket, rows := range tx.ov.writes {
				for key, e := range rows {
					writes++
					if e.summaryPending {
						t.Fatal("accounting left pending placeholder", bucket, key)
					}
					if !e.deleted {
						expected += len(e.value)
					}
				}
			}
			for _, c := range tx.ov.counters {
				if c.dirty {
					writes++
				}
			}
			if expected != measured || tx.Writes() != writes {
				t.Fatal("write/byte accounting drift", measured, expected, tx.Writes(), writes)
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewSummaryScanCallbackUpdatesNextValue(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Date(2026, 11, 9, 1, 0, 0, 0, time.UTC)
	s.clock = func() time.Time { return now }
	cfg := testGroupRetention()
	cfg.MaxRecords = 1
	cfg.Slots = 256
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	ids := []string{commitSensor(t, s, 1), commitSensor(t, s, 2)}
	if err := s.Update(func(tx *Tx) error {
		return tx.WithGroupSummaryBatch(func() error {
			first, err := tx.EvidenceGroupFor(ids[0])
			if err != nil {
				return err
			}
			second, err := tx.EvidenceGroupFor(ids[1])
			if err != nil {
				return err
			}
			seen := 0
			return tx.ForEach(evidenceGroups, "", "", func(id string, raw []byte) error {
				seen++
				if id == first.ID {
					return tx.GroupCustodyTransition(ids[1], false, true)
				}
				if id == second.ID {
					var got EvidenceGroup
					if err := json.Unmarshal(raw, &got); err != nil {
						return err
					}
					if got.PendingCustody != 1 || seen != 2 {
						t.Fatal("later scan value missed callback write", got.PendingCustody, seen)
					}
				}
				return nil
			})
		})
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewSummarySnapshotDoesNotPublishPendingDTO(t *testing.T) {
	s, ids := summaryBatchFixture(t, 1)
	head := s.JournalHead()
	ready := make(chan error, 1)
	release := make(chan struct{})
	done := make(chan error, 1)
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	go func() {
		done <- s.Update(func(tx *Tx) error {
			return tx.WithGroupSummaryBatch(func() error {
				if err := applySummaryChanges(tx, ids); err != nil {
					ready <- err
					return err
				}
				ready <- nil
				<-release
				return nil
			})
		})
	}()
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	if err := s.Snapshot(context.Background(), func(tx *Tx, _ catalog.Tx, _ []string) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err != nil {
			return err
		}
		current, _ := tx.Head()
		if g.PendingCustody != 0 || current != head {
			t.Fatal("backup snapshot saw pending summary", g.PendingCustody, current, head)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err == nil && g.PendingCustody != 1 {
			t.Fatal("committed summary absent", g.PendingCustody)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewSummaryRecoveredPanicCannotCommitPlaceholder(t *testing.T) {
	s, ids := summaryBatchFixture(t, 1)
	var id string
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(ids[0])
		if err == nil {
			id = g.ID
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	outerErr := s.Update(func(tx *Tx) error {
		func() {
			defer func() { _ = recover() }()
			_ = tx.WithGroupSummaryBatch(func() error {
				if err := applySummaryChanges(tx, ids); err != nil {
					return err
				}
				panic("review recovered scope panic")
			})
		}()
		return nil
	})
	if err := s.View(func(tx *Tx) error {
		raw := tx.GetRaw(evidenceGroups, id)
		t.Logf("recovered panic: outer_error=%v persisted_group_bytes=%d", outerErr, len(raw))
		if !json.Valid(raw) {
			t.Error("pending summary placeholder committed as non-JSON", string(raw))
		}
		return tx.err
	}); err != nil {
		t.Fatal(err)
	}
	if outerErr == nil {
		t.Error("recovered scope panic did not fail containing transaction")
	}
}
