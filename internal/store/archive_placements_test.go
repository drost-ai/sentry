package store

import (
	"bytes"
	"testing"
)

func TestArchivePlacementPreferencesNeverCacheAMiss(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	var original []byte
	var hints ArchivePlacements
	if err := s.View(func(tx *Tx) error {
		var err error
		original, err = tx.RecordEnvelope(id)
		if err != nil {
			return err
		}
		group, err := tx.RecordNativePlacement(id)
		hints = ArchivePlacements{History: tx.ArchivePlacementHistory(), Groups: map[string]string{id: group}}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.nativeGroups()
		if err != nil {
			return err
		}
		return g.CreateGroup("hint_decoy")
	}); err != nil {
		t.Fatal(err)
	}
	for _, group := range []string{hints.Groups[id], "hint_decoy", "missing_group", "invalid group"} {
		if err := s.View(func(tx *Tx) error {
			tx.PrefetchArchivePlacements([]string{id}, ArchivePlacements{History: hints.History, Groups: map[string]string{id: group}})
			got, err := tx.RecordEnvelope(id)
			if err == nil && !bytes.Equal(got, original) {
				t.Error("preference changed verified bytes")
			}
			return err
		}); err != nil {
			t.Fatal(group, err)
		}
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_archiveplacementtest"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		tx.PrefetchArchivePlacements([]string{id}, hints)
		if _, cached := tx.reads[bucketRecords][id]; cached {
			t.Error("discarded-history preference was used")
		}
		got, err := tx.RecordEnvelope(id)
		if err == nil && !bytes.Equal(got, original) {
			t.Error("history fallback changed bytes")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestArchivePlacementPreferenceKeepsExtractedLegacyOverride(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	var hints ArchivePlacements
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		hints = ArchivePlacements{History: tx.ArchivePlacementHistory(), Groups: map[string]string{id: g.DerivedID()}}
		if err := tx.ProtectGroupEvidence(id, "hold", "preferred-legacy", true); err != nil {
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
		tx.PrefetchArchivePlacements([]string{id}, hints)
		facts, err := tx.RecordFacts(id)
		if err != nil {
			return err
		}
		if !facts.Found || facts.Group != "" {
			t.Error("native preference hid current legacy exception")
		}
		_, err = tx.RecordEnvelope(id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestArchivePlacementPreferenceLeavesUnknownIDsGlobal(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	_ = commitSensor(t, s, 1)
	id := layoutSensorRecord(99).Identity.EvidenceID()
	if err := s.View(func(tx *Tx) error {
		tx.PrefetchArchivePlacements([]string{id}, ArchivePlacements{History: tx.ArchivePlacementHistory(), Groups: map[string]string{id: "missing_group"}})
		if tx.GetRaw(bucketRecords, id) != nil {
			t.Error("unknown identity invented")
		}
		if tx.NativeGroupWork().Reads == 0 {
			t.Error("missing preferred group bypassed global lookup")
		}
		return tx.err
	}); err != nil {
		t.Fatal(err)
	}
}
