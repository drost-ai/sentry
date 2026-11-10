package store

import (
	"errors"
	"fmt"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

type pointMembershipSpy struct {
	catalog.Tx
	catalog.GroupTx
	catalog.GroupMembershipTx
	full, rows int
	named      []string
	fail       error
}

func (s *pointMembershipSpy) MembershipGroups() ([]catalog.GroupState, error) {
	s.full++
	rows, err := s.GroupMembershipTx.MembershipGroups()
	s.rows += len(rows)
	return rows, err
}

type pointNamespaceSpy struct {
	*pointMembershipSpy
	namespace catalog.GroupNamespaceMembershipTx
}

func (s *pointNamespaceSpy) MembershipGroupsForBucket(bucket string) ([]catalog.GroupState, error) {
	s.named = append(s.named, bucket)
	if s.fail != nil {
		return nil, s.fail
	}
	rows, err := s.namespace.MembershipGroupsForBucket(bucket)
	s.rows += len(rows)
	return rows, err
}

func TestPointMembershipNarrowsNamespacesWithoutHidingDuplicatesOrFallback(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableGroupKeyRouting(); err != nil {
		t.Fatal(err)
	}
	evidence := layoutSensorRecord(1).Identity.EvidenceID()
	journalKey := seqKey(1)
	if err := s.Update(func(tx *Tx) error {
		g, _ := tx.nativeGroups()
		for n := range 32 {
			id := fmt.Sprintf("irrelevant_%02d", n)
			if err := g.CreateGroup(id); err != nil {
				return err
			}
			if err := g.PutGroup(id, "sensor_index", []byte("index"), []byte("unrelated")); err != nil {
				return err
			}
		}
		for _, row := range []struct{ id, bucket, key, value string }{{"record_group", "records", evidence, "record"}, {"custody_group", "custody", evidence, "custody"}, {"journal_group", "journal", journalKey, "journal"}} {
			if err := g.CreateGroup(row.id); err != nil {
				return err
			}
			if err := g.PutGroup(row.id, row.bucket, []byte(row.key), []byte(row.value)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		original := tx.btx
		defer func() { tx.btx = original }()
		spy := &pointMembershipSpy{Tx: original, GroupTx: original.(catalog.GroupTx), GroupMembershipTx: original.(catalog.GroupMembershipTx)}
		namespace, has := original.(catalog.GroupNamespaceMembershipTx)
		if has {
			tx.btx = &pointNamespaceSpy{pointMembershipSpy: spy, namespace: namespace}
		} else {
			tx.btx = spy
		}
		for _, row := range []struct{ bucket, key, value string }{{"records", evidence, "record"}, {"custody", evidence, "custody"}, {"journal", journalKey, "journal"}} {
			got, err := tx.getGroupedValues(row.bucket, [][]byte{[]byte(row.key)})
			if err != nil {
				return err
			}
			if string(got[row.key].Value) != row.value {
				t.Fatal("point lookup lost relevant namespace", row.bucket, got)
			}
		}
		if has {
			if spy.full != 0 || len(spy.named) != 3 || spy.rows != 3 {
				t.Fatal("point lookup transferred unrelated full registry", spy.full, spy.named, spy.rows)
			}
			sentinel := errors.New("namespace query failed")
			spy.fail = sentinel
			if _, err := tx.getGroupedValues("custody", [][]byte{[]byte(evidence)}); !errors.Is(err, sentinel) {
				t.Fatal("namespace failure hidden", err)
			}
		} else if spy.full != 3 {
			t.Fatal("backend without namespace capability lost full fallback", spy.full)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Same-transaction native mutation must remain visible, including a second
	// group with the same evidence ID. Namespace narrowing is not a duplicate
	// waiver and may not install a stale/partial full-registry cache.
	err := s.Update(func(tx *Tx) error {
		g, _ := tx.nativeGroups()
		if err := g.CreateGroup("duplicate_record"); err != nil {
			return err
		}
		if err := g.PutGroup("duplicate_record", "records", []byte(evidence), []byte("duplicate")); err != nil {
			return err
		}
		_, err := tx.getGroupedValues("records", [][]byte{[]byte(evidence)})
		return err
	})
	if !errors.Is(err, catalog.ErrDuplicateGroupedKey) {
		t.Fatal("same-transaction duplicate escaped narrowed lookup", err)
	}
}
