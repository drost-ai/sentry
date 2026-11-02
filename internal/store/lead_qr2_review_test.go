package store

import "testing"

func TestLeadQR2NormalTombstonesMigrateAndValidate(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		name := "schema3"
		if legacy {
			name = "schema2"
		}
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			s := e.open(t, nil)
			id := commitSensor(t, s, 1)
			if legacy {
				demote(t, s, id)
			}
			if err := s.Update(func(tx *Tx) error {
				if _, err := tx.ExpireRaw(id, "normal retention"); err != nil {
					return err
				}
				return tx.ExpireDerived(id, "normal retention")
			}); err != nil {
				t.Fatal(err)
			}
			s.Close()
			s = e.open(t, nil)
			defer s.Close()
			var ps []Problem
			if err := s.View(func(tx *Tx) error { var err error; ps, err = tx.ValidateIndexes(16); return err }); err != nil {
				t.Fatal(err)
			}
			if len(ps) != 0 {
				t.Errorf("ordinary completed tombstone fails validation: %+v", ps)
			}
			_, done, err := s.MigrateRecordLayout(DefaultLayoutBudget)
			if err != nil || !done {
				t.Errorf("ordinary completed tombstone blocks migration: done=%v err=%v", done, err)
			}
		})
	}
}
