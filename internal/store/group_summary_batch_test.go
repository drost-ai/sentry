package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func summaryBatchFixture(t *testing.T, n int) (*Store, []string) {
	t.Helper()
	e := newEnv(t)
	s := e.open(t, nil)
	t.Cleanup(func() { s.Close() })
	now := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	s.clock = func() time.Time { return now }
	cfg := testGroupRetention()
	cfg.MaxRecords = 100000
	cfg.Slots = 256
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := 1; i <= n; i++ {
		ids = append(ids, commitSensor(t, s, uint64(i)))
	}
	return s, ids
}
func applySummaryChanges(tx *Tx, ids []string) error {
	revision := contract.CustodyRevision{Revision: 2, State: contract.ArchiveCommitted, Transition: contract.CustodyCommitted, At: time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC), SegmentID: "sg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}
	for _, id := range ids {
		if err := tx.GroupCustodyTransition(id, false, true); err != nil {
			return err
		}
		if err := tx.GroupArchiveSegmentMembership(id, "", revision.SegmentID, false); err != nil {
			return err
		}
		if _, _, err := tx.AppendGroupCustodyChange(layoutSensor.Target, id, revision); err != nil {
			return err
		}
	}
	return nil
}
func TestGroupSummaryBatchMatchesImmediateStoredBytes(t *testing.T) {
	for _, n := range []int{16, 64, 256} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			// Both paths use exactly the same authenticated admission identities. The
			// immediate path is observed then rolled back, not compared with random
			// identities from an unrelated catalog. The byte equality is unchanged.
			s, ids := summaryBatchFixture(t, n)
			before := s.JournalHead()
			rollback := errors.New("rollback immediate reference")
			capture := func(tx *Tx) (map[string][][]byte, error) {
				got := map[string][][]byte{}
				for _, bucket := range []string{evidenceGroups, groupArchiveSegments, bucketJournal} {
					after := ""
					if bucket == bucketJournal {
						after = seqKey(before)
					}
					if err := tx.ForEach(bucket, "", after, func(key string, raw []byte) error {
						got[bucket] = append(got[bucket], append([]byte(key+"="), raw...))
						return nil
					}); err != nil {
						return nil, err
					}
				}
				return got, nil
			}
			var oracle map[string][][]byte
			if err := s.Update(func(tx *Tx) error {
				if err := applySummaryChanges(tx, ids); err != nil {
					return err
				}
				var err error
				oracle, err = capture(tx)
				if err != nil {
					return err
				}
				return rollback
			}); !errors.Is(err, rollback) {
				t.Fatal(err)
			}
			if err := s.Update(func(tx *Tx) error {
				return tx.WithGroupSummaryBatch(func() error { return applySummaryChanges(tx, ids) })
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.View(func(tx *Tx) error {
				got, err := capture(tx)
				if err != nil {
					return err
				}
				if !reflect.DeepEqual(got, oracle) {
					t.Fatal("deferred summaries changed group/reference/journal bytes")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
func TestGroupSummaryBatchOwnReadsRollbackAndBorrowedBytes(t *testing.T) {
	s, ids := summaryBatchFixture(t, 3)
	if err := s.Update(func(tx *Tx) error {
		return tx.WithGroupSummaryBatch(func() error {
			if err := applySummaryChanges(tx, ids[:1]); err != nil {
				return err
			}
			group, err := tx.EvidenceGroupFor(ids[0])
			if err != nil {
				return err
			}
			if group.PendingCustody != 1 {
				t.Fatal("typed read missed pending mutation", group)
			}
			group.Segments["caller-only"] = 123 // returned maps are detached
			if current, err := tx.EvidenceGroup(group.ID); err != nil || current.Segments["caller-only"] != 0 {
				t.Fatal("typed alias escaped", current, err)
			}
			sp := tx.Savepoint()
			if err := applySummaryChanges(tx, ids[1:2]); err != nil {
				return err
			}
			tx.RollbackTo(sp)
			current, err := tx.EvidenceGroup(group.ID)
			if err != nil || current.PendingCustody != 1 {
				t.Fatal("rollback retained buffered mutation", current, err)
			}
			raw := tx.GetRaw(evidenceGroups, group.ID)
			at := bytes.Index(raw, []byte(`"pending_custody":1`))
			if at < 0 {
				t.Fatal("raw own write missing")
			}
			raw[at+len(`"pending_custody":`)] = '7'
			current, err = tx.EvidenceGroup(group.ID)
			if err != nil || current.PendingCustody != 7 {
				t.Fatal("borrowed mutation hidden", current, err)
			}
			tx.DiscardReadCache()
			current, err = tx.EvidenceGroup(group.ID)
			if err != nil || current.PendingCustody != 7 {
				t.Fatal(current, err)
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
}
func TestGroupSummaryBatchFailureCannotCommitPartialScope(t *testing.T) {
	s, ids := summaryBatchFixture(t, 2)
	before := s.JournalHead()
	failure := errors.New("scope aborted")
	if err := s.Update(func(tx *Tx) error {
		err := tx.WithGroupSummaryBatch(func() error {
			if err := applySummaryChanges(tx, ids); err != nil {
				return err
			}
			return failure
		})
		if err != failure {
			t.Fatal(err)
		}
		group, err := tx.EvidenceGroupFor(ids[0])
		if err != nil {
			return err
		}
		if group.PendingCustody != 0 || len(group.Segments) != 0 {
			t.Fatal("aborted summaries survived", group)
		}
		return tx.PutRaw("scope_survivor", "value", []byte("yes"))
	}); err != failure {
		t.Fatal("ignored scope error committed its transaction", err)
	}
	if s.JournalHead() != before {
		t.Fatal("aborted scope published events")
	}
}
func TestGroupSummaryBatchRawScanSeesCallbackWrites(t *testing.T) {
	s, ids := summaryBatchFixture(t, 2)
	if err := s.Update(func(tx *Tx) error {
		return tx.WithGroupSummaryBatch(func() error {
			if err := applySummaryChanges(tx, ids[:1]); err != nil {
				return err
			}
			return tx.ForEach(evidenceGroups, "", "", func(_ string, raw []byte) error {
				var g EvidenceGroup
				if err := json.Unmarshal(raw, &g); err != nil {
					return err
				}
				if g.PendingCustody != 1 {
					t.Fatal("scan missed own state", g)
				}
				return nil
			})
		})
	}); err != nil {
		t.Fatal(err)
	}
}
