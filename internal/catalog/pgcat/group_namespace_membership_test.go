package pgcat

import (
	"fmt"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/jackc/pgx/v5"
	"testing"
)

func TestNamespaceMembershipDoesNotTransferUnrelatedGroupsOrCachePartialRegistry(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(40); err != nil {
			return err
		}
		for i := 0; i < 32; i++ {
			id := fmt.Sprintf("records_%02d", i)
			if err := g.CreateGroup(id); err != nil {
				return err
			}
			if err := g.PutGroup(id, "records", []byte("id"), []byte("value")); err != nil {
				return err
			}
		}
		if err := g.CreateGroup("legacy_pending"); err != nil {
			return err
		}
		return g.PutGroup("legacy_pending", "custody_pending", []byte("pending"), []byte("value"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		tx := raw.(*ptx)
		g := raw.(catalog.GroupTx)
		m := raw.(catalog.GroupNamespaceMembershipTx)
		all, err := g.Groups(false)
		if err != nil {
			return err
		}
		if len(all) != 33 {
			t.Fatal("wrong seed", len(all))
		}
		rows, err := m.MembershipGroupsForBucket("custody_pending")
		if err != nil {
			return err
		}
		if len(rows) != 1 || rows[0].ID != "legacy_pending" || !rows[0].NamespaceComplete {
			t.Fatal("unrelated namespace rows transferred", rows)
		}
		if tx.groupSnapshotLoaded {
			t.Fatal("partial namespace result installed as full registry")
		}
		all, err = g.Groups(false)
		if err != nil {
			return err
		}
		if len(all) != 33 {
			t.Fatal("partial discovery hid full registry", len(all))
		}
		if err := g.RetireGroup("legacy_pending"); err != nil {
			return err
		}
		rows, err = m.MembershipGroupsForBucket("custody_pending")
		if err != nil {
			return err
		}
		if len(rows) != 0 {
			t.Fatal("retired namespace retained", rows)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNamespaceMembershipRefreshesDirectLeafDMLAndSavepointRollback(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	var state catalog.GroupState
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		if err := g.CreateGroup("changes"); err != nil {
			return err
		}
		if err := g.PutGroup("changes", "records", []byte("record"), []byte("value")); err != nil {
			return err
		}
		var err error
		state, _, err = g.GroupState("changes")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	leaf := b.quoted + "." + pgx.Identifier{fmt.Sprintf("group_data_%d", state.Slot)}.Sanitize()
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Exec(ctx, "GRANT SELECT,INSERT ON "+leaf+" TO sentry_runtime"); err != nil {
		owner.Close(ctx)
		t.Fatal(err)
	}
	owner.Close(ctx)
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		tx := raw.(*ptx)
		g := raw.(catalog.GroupTx)
		m := raw.(catalog.GroupNamespaceMembershipTx)
		check := func(want int) error {
			rows, err := m.MembershipGroupsForBucket("custody_pending")
			if err == nil && len(rows) != want {
				return fmt.Errorf("current namespace rows=%d,want%d", len(rows), want)
			}
			return err
		}
		if _, err := g.Groups(false); err != nil {
			return err
		} // populate an older full snapshot
		if err := check(0); err != nil {
			return err
		}
		if _, err := tx.tx.Exec(tx.ctx, "SAVEPOINT namespace_change"); err != nil {
			return err
		}
		if _, err := tx.tx.Exec(tx.ctx, "INSERT INTO "+leaf+"(slot,bucket,key,value) VALUES($1,'custody_pending',$2,$3)", state.Slot, []byte("new"), []byte("pending")); err != nil {
			return err
		}
		if err := check(1); err != nil {
			return err
		}
		if _, err := tx.tx.Exec(tx.ctx, "ROLLBACK TO SAVEPOINT namespace_change"); err != nil {
			return err
		}
		if err := check(0); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNamespaceMembershipDoesNotHideMalformedNamespaceArray(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		if err := g.CreateGroup("malformed"); err != nil {
			return err
		}
		return g.PutGroup("malformed", "records", []byte("id"), []byte("value"))
	}); err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	_, err = owner.Exec(ctx, "UPDATE "+b.quoted+".catalog_groups SET buckets=ARRAY[NULL::text] WHERE group_id='malformed'")
	owner.Close(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = b.View(ctx, func(raw catalog.Tx) error {
		_, err := raw.(catalog.GroupNamespaceMembershipTx).MembershipGroupsForBucket("custody_pending")
		return err
	})
	if err == nil {
		t.Fatal("malformed unknown namespace was silently treated as absent")
	}
}
