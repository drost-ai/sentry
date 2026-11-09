package store

import (
	"errors"
	"os"
	"testing"
	"time"
)

func TestGroupIdentityOrdinalsAndDowngradeRefusal(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	s.clock = func() time.Time { return now }
	cfg := testGroupRetention()
	cfg.CustodyMode = SealedGroupCustodyV1
	cfg.ArchiveClass = "standard"
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	ids := []string{commitSensor(t, s, 1), commitSensor(t, s, 2)}
	var group string
	if err := s.View(func(tx *Tx) error {
		for i, id := range ids {
			var row recordEntry
			found, err := tx.readRecordEntry(id, &row)
			if err != nil {
				return err
			}
			if !found || row.GroupOrdinal != uint64(i+1) || row.LocalDurableAt.IsZero() {
				t.Fatal("missing immutable admission ordinal", row)
			}
			group = row.Group
		}
		g, err := tx.EvidenceGroup(group)
		if err != nil {
			return err
		}
		if !g.SealedCustody() || g.Identity.ArchiveClass != "standard" || len(g.Identity.Admission) != 32 {
			t.Fatal("bad immutable identity", g.Identity)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rollback := errors.New("rollback corrupt fixture")
	for _, kind := range []string{"mode-removed", "class-changed", "overdue-changed", "identity-aliased", "boundary-forged"} {
		t.Run(kind, func(t *testing.T) {
			err := s.Update(func(tx *Tx) error {
				g, err := tx.EvidenceGroup(group)
				if err != nil {
					return err
				}
				if kind == "identity-aliased" {
					g.Identity.ArchiveClass = "bad"
					fresh, err := tx.EvidenceGroup(group)
					if err != nil {
						return err
					}
					if fresh.Identity.ArchiveClass != "standard" {
						t.Fatal("caller mutated cached identity")
					}
					return rollback
				}
				if kind == "overdue-changed" {
					g.Identity.OverdueNanos++
				} else if kind == "class-changed" {
					g.Identity.ArchiveClass = "bad"
				} else {
					g.Identity = nil
				}
				if kind == "boundary-forged" {
					b, err := tx.identityBoundary()
					if err != nil {
						return err
					}
					b.LegacyThrough = 999999
					if err := tx.Put(bucketMeta, groupIdentityBoundaryKey, b); err != nil {
						return err
					}
				}
				if err := tx.Put(evidenceGroups, group, g); err != nil {
					return err
				}
				if _, err := tx.EvidenceGroup(group); !errors.Is(err, ErrIntegrity) {
					t.Fatal("corrupt group identity accepted", kind, err)
				}
				return rollback
			})
			if !errors.Is(err, rollback) {
				t.Fatal(err)
			}
		})
	}
}

func TestGroupModeAndClassChangesSplitOpenMembership(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	now := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	s.clock = func() time.Time { return now }
	cfg := testGroupRetention()
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	read := func(id string) *EvidenceGroup {
		var g *EvidenceGroup
		if err := s.View(func(tx *Tx) error { var err error; g, err = tx.EvidenceGroupFor(id); return err }); err != nil {
			t.Fatal(err)
		}
		return g
	}
	firstID := commitSensor(t, s, 1)
	first := read(firstID)
	cfg.CustodyMode = SealedGroupCustodyV1
	cfg.ArchiveClass = "standard"
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	secondID := commitSensor(t, s, 2)
	second := read(secondID)
	if first.ID == second.ID || !read(firstID).Closed || !second.SealedCustody() {
		t.Fatal("mode change reused open membership")
	}
	cfg.ArchiveClass = "sensitive"
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	thirdID := commitSensor(t, s, 3)
	third := read(thirdID)
	if third.ID == second.ID || third.Identity.ArchiveClass != "sensitive" || !read(secondID).Closed {
		t.Fatal("class change reused open membership")
	}
	cfg.CustodyMode = ""
	cfg.ArchiveClass = ""
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	fourth := read(commitSensor(t, s, 4))
	if fourth.SealedCustody() || fourth.ID == third.ID || !read(thirdID).SealedCustody() {
		t.Fatal("admission off reinterpreted stored groups")
	}
}

// Synthetic schema27 fixture: the real predecessor-binary gate is separate.
func TestGroupIdentityUpgradeKeepsLegacyMembershipUninterpreted(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	now := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	s.clock = func() time.Time { return now }
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	var original string
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		original = g.ID
		g.Identity = nil
		if err := tx.Put(evidenceGroups, g.ID, g); err != nil {
			return err
		}
		if err := tx.Delete(bucketMeta, groupIdentityBoundaryKey); err != nil {
			return err
		}
		return tx.PutRaw(bucketMeta, "schema_version", []byte("27"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = e.open(t, nil)
	defer s.Close()
	s.clock = func() time.Time { return now }
	if s.Recovery().UpgradedFrom != 27 {
		t.Fatal("old schema not upgraded")
	}
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroup(original)
		if err != nil {
			return err
		}
		if g.Identity != nil || g.SealedCustody() {
			t.Fatal("legacy group was backfilled/reinterpreted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cfg := testGroupRetention()
	cfg.CustodyMode = SealedGroupCustodyV1
	cfg.ArchiveClass = "standard"
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	newID := commitSensor(t, s, 2)
	if err := s.View(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(newID)
		if err != nil {
			return err
		}
		if g.ID == original || !g.SealedCustody() {
			t.Fatal("new mode reused legacy open group")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAuthenticatedGroupCatalogRefusesActualSchema27Writer(t *testing.T) {
	actualGroupFormatWriterRefused(t, 27, os.Getenv("SENTRY_SCHEMA27_WRITER_PROBE"))
}

func TestGroupOverduePolicyChangesCloseRatherThanReinterpretAdmission(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	fixed := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	s.clock = func() time.Time { return fixed }
	cfg := testGroupRetention()
	cfg.CustodyMode = SealedGroupCustodyV1
	cfg.ArchiveClass = "standard"
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	first := commitSensor(t, s, 1)
	var old *EvidenceGroup
	if err := s.View(func(tx *Tx) error { var err error; old, err = tx.EvidenceGroupFor(first); return err }); err != nil {
		t.Fatal(err)
	}
	cfg.CustodyOverdueNanos = int64(5 * time.Minute)
	if err := s.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	second := commitSensor(t, s, 2)
	if err := s.View(func(tx *Tx) error {
		current, err := tx.EvidenceGroupFor(second)
		if err != nil {
			return err
		}
		prior, err := tx.EvidenceGroup(old.ID)
		if err != nil {
			return err
		}
		if prior.ID == current.ID || !prior.Closed || prior.CustodyOverdueAfter() != 10*time.Minute || current.CustodyOverdueAfter() != 5*time.Minute {
			t.Fatal("overdue policy reinterpreted old admissions", prior, current)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
