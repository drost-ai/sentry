package store

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func reviewIdentityConfig(sealed bool) GroupRetention {
	c := testGroupRetention()
	if sealed {
		c.CustodyMode = SealedGroupCustodyV1
		c.ArchiveClass = "standard"
	}
	return c
}

func TestReviewGroupIdentityCannotReplayAnotherCatalogOrigin(t *testing.T) {
	a := newEnv(t)
	b := newEnv(t)
	b.keyFile = a.keyFile
	one := a.open(t, nil)
	defer one.Close()
	two := b.open(t, nil)
	defer two.Close()
	now := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	one.clock = func() time.Time { return now }
	two.clock = one.clock
	if err := one.ConfigureEvidenceGroups(reviewIdentityConfig(true)); err != nil {
		t.Fatal(err)
	}
	if err := two.ConfigureEvidenceGroups(reviewIdentityConfig(false)); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, one, 1)
	_ = commitSensor(t, two, 1)
	var signed GroupIdentity
	if err := one.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err == nil {
			signed = *g.Identity
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if signed.Catalog == two.catalogID {
		t.Fatal("fixture catalogs unexpectedly share identity")
	}
	abort := errors.New("rollback origin replay fixture")
	err := two.Update(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		if g.SealedCustody() {
			t.Fatal("fixture recipient already sealed mode")
		}
		g.Identity = &signed
		if err := tx.Put(evidenceGroups, g.ID, g); err != nil {
			return err
		}
		got, err := tx.EvidenceGroup(g.ID)
		if !errors.Is(err, ErrIntegrity) {
			t.Errorf("foreign signed identity accepted in recipient catalog: origin=%s current=%s sealed=%t err=%v", signed.Catalog, two.catalogID, got != nil && got.SealedCustody(), err)
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
}

func TestReviewGroupOrdinalRollbackAndRestoreOriginRemainExact(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	s.clock = func() time.Time { return now }
	if err := s.ConfigureEvidenceGroups(reviewIdentityConfig(true)); err != nil {
		t.Fatal(err)
	}
	first := commitSensor(t, s, 1)
	out, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{layoutSensorRecord(2), layoutSensorRecord(3)}, []SensorHook{func(tx *Tx, r *contract.SensorRecord, id string, o *contract.SensorObservation) error {
		if r.Identity.Sequence == 2 {
			return contract.Errorf(contract.ErrInvalidRequest, "reject middle member")
		}
		return nil
	}})
	if err != nil || len(out) != 2 || out[0].Err == nil || out[1].Err != nil {
		t.Fatal("partial reject fixture", out, err)
	}
	var identity GroupIdentity
	var rawIdentity []byte
	var beforeHistory string
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(first)
		if err != nil {
			return err
		}
		if g.Count != 2 {
			t.Fatal("rejected member left a membership hole/count", g.Count)
		}
		identity = *g.Identity
		var row recordEntry
		found, err := tx.readRecordEntry(out[1].Receipt.EvidenceID, &row)
		if err != nil {
			return err
		}
		if !found || row.GroupOrdinal != 2 || row.LocalDurableAt.IsZero() {
			t.Fatal("ordinal followed source sequence or rejected allocation", row.GroupOrdinal)
		}
		rawIdentity = []byte(g.Identity.MAC)
		beforeHistory = tx.ArchivePlacementHistory()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_identity_review_restore"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(first)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(identity, *g.Identity) || !bytes.Equal(rawIdentity, []byte(g.Identity.MAC)) {
			t.Fatal("current history rewrote retained admission identity")
		}
		if beforeHistory == tx.ArchivePlacementHistory() {
			t.Fatal("restore did not change active history")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReviewCurrentSchemaRefusesDeletedBoundaryOnReopen(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	if err := s.Update(func(tx *Tx) error { return tx.Delete(bucketMeta, groupIdentityBoundaryKey) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation})
	if reopened != nil {
		reopened.Close()
	}
	if !errors.Is(err, ErrIntegrity) {
		t.Fatal("current schema silently recreated deleted boundary", err)
	}
}
