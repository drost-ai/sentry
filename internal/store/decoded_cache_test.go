package store

import (
	"bytes"
	"testing"
	"time"
)

func TestDecodedCacheDetectsRawValueChanges(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	if err := s.Update(func(tx *Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		raw := tx.GetRaw(evidenceGroups, g.ID)
		at := bytes.Index(raw, []byte(`"count":1`))
		if at < 0 {
			t.Fatal("fixture count missing")
		}
		raw[at+len(`"count":`)] = '2'
		changed, err := tx.EvidenceGroup(g.ID)
		if err != nil {
			return err
		}
		if changed.Count != 2 {
			t.Fatal("raw byte mutation hidden by cache", changed.Count)
		}
		return ErrIntegrity
	}); err != ErrIntegrity {
		t.Fatal(err)
	}
}

func TestDecodedGroupValuesRemainDetachedAcrossWritesAndRollback(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	if err := s.Update(func(tx *Tx) error {
		original, err := tx.EvidenceGroupFor(id)
		if err != nil {
			return err
		}
		g, err := tx.EvidenceGroup(original.ID)
		if err != nil {
			return err
		}
		g.Count = 123
		for k, v := range g.Sources {
			v.Count = 999
			g.Sources[k] = v
		}
		again, err := tx.EvidenceGroup(original.ID)
		if err != nil {
			return err
		}
		if again.Count != original.Count {
			t.Fatal("unwritten scalar mutation leaked")
		}
		for _, v := range again.Sources {
			if v.Count != 1 {
				t.Fatal("unwritten map mutation leaked")
			}
		}
		sp := tx.Savepoint()
		if err := tx.putEvidenceGroup(g); err != nil {
			return err
		}
		written, err := tx.EvidenceGroup(g.ID)
		if err != nil {
			return err
		}
		if written.Count != 123 {
			t.Fatal("own write hidden by cache")
		}
		tx.RollbackTo(sp)
		rolled, err := tx.EvidenceGroup(g.ID)
		if err != nil {
			return err
		}
		if rolled.Count != original.Count {
			t.Fatal("cached newer value survived rollback")
		}
		tx.DiscardReadCache()
		fresh, err := tx.EvidenceGroup(g.ID)
		if err != nil {
			return err
		}
		if fresh.Count != original.Count {
			t.Fatal("cache eviction changed snapshot")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDecodedRecordRechecksCurrentGroupExpiryAndRollback(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if err := s.ConfigureEvidenceGroups(testGroupRetention()); err != nil {
		t.Fatal(err)
	}
	id := commitSensor(t, s, 1)
	if err := s.Update(func(tx *Tx) error {
		var first recordEntry
		if _, err := tx.readRecordEntry(id, &first); err != nil {
			return err
		}
		if first.ExpiredAt != nil {
			t.Fatal("test starts expired")
		}
		first.GroupIndexKeys = append(first.GroupIndexKeys, "unwritten marker")
		var second recordEntry
		if _, err := tx.readRecordEntry(id, &second); err != nil {
			return err
		}
		for _, k := range second.GroupIndexKeys {
			if k == "unwritten marker" {
				t.Fatal("record slice mutation leaked")
			}
		}
		g, err := tx.EvidenceGroup(first.Group)
		if err != nil {
			return err
		}
		sp := tx.Savepoint()
		at := s.Now().Add(time.Second)
		g.RawRetiredAt = &at
		if err := tx.putEvidenceGroup(g); err != nil {
			return err
		}
		var expired recordEntry
		if _, err := tx.readRecordEntry(id, &expired); err != nil {
			return err
		}
		if expired.ExpiredAt == nil || !expired.ExpiredAt.Equal(at) {
			t.Fatal("cached base row hid current group expiry")
		}
		tx.RollbackTo(sp)
		// The same encoded base row is still cached; expiry must be
		// synthesized from the current overlay descriptor on every read.

		var rolled recordEntry
		if _, err := tx.readRecordEntry(id, &rolled); err != nil {
			return err
		}
		if rolled.ExpiredAt != nil {
			t.Fatal("synthesized expiry leaked through decoded cache")
		}
		return ErrIntegrity
	}); err != ErrIntegrity {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error { _, err := tx.RecordEnvelope(id); return err }); err != nil {
		t.Fatal("aborted cache test changed durable evidence", err)
	}
}
