package pgcat

import (
	"bytes"
	"fmt"
	"slices"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/jackc/pgx/v5"
)

func TestReviewJournalDirectMutationFence(t *testing.T) {
	for _, directLeaf := range []bool{false, true} {
		t.Run(fmt.Sprint("leaf=", directLeaf), func(t *testing.T) {
			_, db := setup(t)
			b := open(t, db)
			defer b.Close()
			var a, c catalog.GroupState
			if err := b.Update(ctx, func(raw catalog.Tx) error {
				g := raw.(catalog.GroupTx)
				if err := g.PrepareGroupSlots(2); err != nil {
					return err
				}
				for _, id := range []string{"journal_actual", "unexpected_namespace"} {
					if err := g.CreateGroup(id); err != nil {
						return err
					}
				}
				var err error
				a, _, err = g.GroupState("journal_actual")
				if err != nil {
					return err
				}
				c, _, err = g.GroupState("unexpected_namespace")
				return err
			}); err != nil {
				t.Fatal(err)
			}
			table := b.quoted + ".catalog_group_entries"
			if directLeaf {
				table = b.quoted + "." + pgx.Identifier{fmt.Sprintf("group_data_%d", a.Slot)}.Sanitize()
				owner, err := pgx.Connect(ctx, db.OwnerDSN)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := owner.Exec(ctx, "GRANT SELECT,INSERT,UPDATE,DELETE ON "+table+" TO sentry_runtime"); err != nil {
					t.Fatal(err)
				}
				owner.Close(ctx)
			}
			if err := b.Update(ctx, func(raw catalog.Tx) error {
				p := raw.(*ptx)
				g := raw.(catalog.GroupTx)
				m := raw.(catalog.GroupMembershipTx)
				get := func(id string) (catalog.GroupState, error) { s, _, err := g.GroupState(id); return s, err }
				install := func(id string) (catalog.GroupState, error) {
					s, err := get(id)
					if err != nil {
						return s, err
					}
					return s, m.InstallGroupRangeHead(s, []byte("review head"))
				}
				check := func(before catalog.GroupState, delta uint64, head bool, namespace string) error {
					// Exercise the refresh after direct SQL, not only direct registry reads.
					groups, err := m.MembershipGroups()
					if err != nil {
						return err
					}
					for _, s := range groups {
						if s.ID == before.ID {
							if s.KeyRevision != before.KeyRevision+delta || (len(s.KeyFilterHead) > 0) != head || namespace != "" && !slices.Contains(s.Buckets, namespace) {
								return fmt.Errorf("wrong fence/namespace: before=%+v after=%+v delta=%d head=%v namespace=%s", before, s, delta, head, namespace)
							}
							return nil
						}
					}
					return fmt.Errorf("lost group %s", before.ID)
				}
				mutate := func(sql string, args ...any) error { _, err := p.tx.Exec(p.ctx, sql, args...); return err }
				before, err := install(a.ID)
				if err != nil {
					return err
				}
				if err := mutate("INSERT INTO "+table+"(slot,bucket,key,value) VALUES($1,'journal',$2,$3)", a.Slot, []byte("one"), []byte("value")); err != nil {
					return err
				}
				if err := check(before, 1, false, "journal"); err != nil {
					return err
				}
				before, err = install(a.ID)
				if err != nil {
					return err
				}
				if err := mutate("UPDATE "+table+" SET value=$1 WHERE slot=$2 AND bucket='journal'", []byte("changed"), a.Slot); err != nil {
					return err
				}
				if err := check(before, 0, true, "journal"); err != nil {
					return err
				}
				if err := mutate("UPDATE "+table+" SET key=$1 WHERE slot=$2 AND bucket='journal'", []byte("two"), a.Slot); err != nil {
					return err
				}
				if err := check(before, 1, false, "journal"); err != nil {
					return err
				}
				before, err = install(a.ID)
				if err != nil {
					return err
				}
				if err := mutate("UPDATE "+table+" SET bucket='other' WHERE slot=$1 AND bucket='journal'", a.Slot); err != nil {
					return err
				}
				if err := check(before, 1, false, "other"); err != nil {
					return err
				}
				before, err = install(a.ID)
				if err != nil {
					return err
				}
				if err := mutate("UPDATE "+table+" SET bucket='journal' WHERE slot=$1 AND bucket='other'", a.Slot); err != nil {
					return err
				}
				if err := check(before, 1, false, "journal"); err != nil {
					return err
				}
				// Cross-partition moves target the parent; both bindings must be fenced.
				before, err = install(a.ID)
				if err != nil {
					return err
				}
				dest, err := install(c.ID)
				if err != nil {
					return err
				}
				if err := mutate("UPDATE "+b.quoted+".catalog_group_entries SET slot=$1 WHERE slot=$2 AND bucket='journal'", c.Slot, a.Slot); err != nil {
					return err
				}
				if err := check(before, 1, false, "journal"); err != nil {
					return err
				}
				if err := check(dest, 1, false, "journal"); err != nil {
					return err
				}
				dest, err = install(c.ID)
				if err != nil {
					return err
				}
				if err := mutate("DELETE FROM "+b.quoted+".catalog_group_entries WHERE slot=$1 AND bucket='journal'", c.Slot); err != nil {
					return err
				}
				if err := check(dest, 1, false, "journal"); err != nil {
					return err
				}
				// Savepoint rollback must restore both membership revision and head.
				before, err = install(a.ID)
				if err != nil {
					return err
				}
				if err := mutate("SAVEPOINT review_rollback"); err != nil {
					return err
				}
				if err := mutate("INSERT INTO "+table+"(slot,bucket,key,value) VALUES($1,'journal',$2,$3)", a.Slot, []byte("rolled back"), []byte("value")); err != nil {
					return err
				}
				if err := mutate("ROLLBACK TO SAVEPOINT review_rollback"); err != nil {
					return err
				}
				if err := check(before, 0, true, "journal"); err != nil {
					return err
				}
				current, err := get(a.ID)
				if err != nil {
					return err
				}
				if !bytes.Equal(current.KeyFilterHead, []byte("review head")) {
					return fmt.Errorf("rollback changed head")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
