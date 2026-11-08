package pgcat

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/jackc/pgx/v5"
)

func TestPendingRangeFenceCoversDirectLeafInsertMoveAndDeletion(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	var state catalog.GroupState
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		if err := g.CreateGroup("pending_range"); err != nil {
			return err
		}
		if err := g.PutGroup("pending_range", "records", []byte("record"), []byte("value")); err != nil {
			return err
		}
		var err error
		state, _, err = g.GroupState("pending_range")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	leaf := b.quoted + "." + pgx.Identifier{fmt.Sprintf("group_data_%d", state.Slot)}.Sanitize()
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, "GRANT SELECT,INSERT,UPDATE,DELETE ON "+leaf+" TO sentry_runtime"); err != nil {
		t.Fatal(err)
	}
	owner.Close(ctx)
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		tx := raw.(*ptx)
		m := raw.(catalog.GroupMembershipTx)
		install := func() error {
			var err error
			state, _, err = raw.(catalog.GroupTx).GroupState(state.ID)
			if err != nil {
				return err
			}
			return m.InstallGroupKeyFilter(state, []byte("range head"), []byte{1})
		}
		check := func(delta uint64, hasHead bool) error {
			current, _, err := raw.(catalog.GroupTx).GroupState(state.ID)
			if err != nil {
				return err
			}
			if current.KeyRevision != state.KeyRevision+delta || (len(current.KeyFilterHead) > 0) != hasHead {
				return fmt.Errorf("wrong native fence after pending mutation: %v", current)
			}
			return nil
		}
		if err := install(); err != nil {
			return err
		}
		if _, err := tx.tx.Exec(tx.ctx, "INSERT INTO "+leaf+"(slot,bucket,key,value) VALUES($1,'custody_pending',$2,$3)", state.Slot, []byte("aa"), []byte("pending")); err != nil {
			return err
		}
		if err := check(1, false); err != nil {
			return err
		}
		if err := install(); err != nil {
			return err
		}
		if _, err := tx.tx.Exec(tx.ctx, "UPDATE "+leaf+" SET value=$1 WHERE slot=$2 AND bucket='custody_pending' AND key=$3", []byte("overdue"), state.Slot, []byte("aa")); err != nil {
			return err
		}
		if err := check(0, true); err != nil {
			return err
		}
		if _, err := tx.tx.Exec(tx.ctx, "UPDATE "+leaf+" SET key=$1 WHERE slot=$2 AND bucket='custody_pending' AND key=$3", []byte("zz"), state.Slot, []byte("aa")); err != nil {
			return err
		}
		if err := check(1, false); err != nil {
			return err
		}
		if err := install(); err != nil {
			return err
		}
		if _, err := tx.tx.Exec(tx.ctx, "DELETE FROM "+leaf+" WHERE slot=$1 AND bucket='custody_pending'", state.Slot); err != nil {
			return err
		}
		if err := check(0, true); err != nil {
			return err
		}
		if err := m.ScanGroupPendingKeys(state.ID, func(k []byte) error { return fmt.Errorf("deleted pending key still visible: %x", k) }); err != nil {
			return err
		}
		current, _, err := raw.(catalog.GroupTx).GroupState(state.ID)
		if err == nil && !bytes.Equal(current.KeyFilterHead, []byte("range head")) {
			return fmt.Errorf("deletion changed a safe superset head")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
