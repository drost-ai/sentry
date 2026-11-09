package pgcat

import (
	"fmt"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/jackc/pgx/v5"
)

func TestMembershipTriggersCoverDirectLeafWritesAndFreshSnapshots(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	var original catalog.GroupState
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		g := raw.(catalog.GroupTx)
		if err := g.PrepareGroupSlots(2); err != nil {
			return err
		}
		if err := g.CreateGroup("first"); err != nil {
			return err
		}
		if err := g.PutGroup("first", "records", []byte("a"), []byte("first")); err != nil {
			return err
		}
		var err error
		original, _, err = g.GroupState("first")
		if err != nil {
			return err
		}
		return raw.(catalog.GroupMembershipTx).InstallGroupKeyFilter(original, []byte("one"), []byte{1})
	}); err != nil {
		t.Fatal(err)
	}
	leaf := b.quoted + "." + pgx.Identifier{fmt.Sprintf("group_data_%d", original.Slot)}.Sanitize()
	owner, err := pgx.Connect(ctx, db.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	// Deliberately grant this test-only path. Production has no leaf grants.
	if _, err := owner.Exec(ctx, "GRANT SELECT,INSERT,UPDATE,DELETE ON "+leaf+" TO sentry_runtime"); err != nil {
		t.Fatal(err)
	}
	owner.Close(ctx)
	if err := b.Update(ctx, func(raw catalog.Tx) error {
		tx := raw.(*ptx)
		m := raw.(catalog.GroupMembershipTx)
		if _, err := m.MembershipGroups(); err != nil { // cache the old head
			return err
		}
		if _, err := tx.tx.Exec(tx.ctx, "INSERT INTO "+leaf+"(slot,bucket,key,value) VALUES($1,'records',$2,$3)", original.Slot, []byte("b"), []byte("second")); err != nil {
			return err
		}
		groups, err := m.MembershipGroups()
		if err != nil {
			return err
		}
		if len(groups) != 1 || groups[0].KeyRevision != original.KeyRevision+1 || len(groups[0].KeyFilterHead) != 0 {
			return fmt.Errorf("direct leaf mutation kept old certificate: %+v", groups)
		}
		current := groups[0]
		if err := m.InstallGroupKeyFilter(current, []byte("two"), []byte{3}); err != nil {
			return err
		}
		if _, err := tx.tx.Exec(tx.ctx, "UPDATE "+leaf+" SET value=$1 WHERE slot=$2 AND bucket='records' AND key=$3", []byte("new value"), original.Slot, []byte("b")); err != nil {
			return err
		}
		groups, err = m.MembershipGroups()
		if err != nil {
			return err
		}
		if groups[0].KeyRevision != current.KeyRevision || groups[0].ValueRevision <= current.ValueRevision || string(groups[0].KeyFilterHead) != "two" {
			return fmt.Errorf("value-only leaf update invalidated membership: %+v", groups[0])
		}
		if _, err := tx.tx.Exec(tx.ctx, "UPDATE "+leaf+" SET key=$1 WHERE slot=$2 AND bucket='records' AND key=$3", []byte("c"), original.Slot, []byte("b")); err != nil {
			return err
		}
		groups, err = m.MembershipGroups()
		if err != nil {
			return err
		}
		if groups[0].KeyRevision != current.KeyRevision+1 || len(groups[0].KeyFilterHead) != 0 {
			return fmt.Errorf("leaf key move bypassed invalidation: %+v", groups[0])
		}
		if _, err := tx.tx.Exec(tx.ctx, "DELETE FROM "+leaf+" WHERE slot=$1 AND bucket='records' AND key=$2", original.Slot, []byte("c")); err != nil {
			return err
		}
		groups, err = m.MembershipGroups()
		if err == nil && groups[0].KeyRevision != current.KeyRevision+2 {
			return fmt.Errorf("leaf deletion did not advance membership: %+v", groups[0])
		}
		if err != nil {
			return err
		}
		previous := groups[0].KeyRevision
		if _, err := tx.tx.Exec(tx.ctx, "INSERT INTO "+leaf+"(slot,bucket,key,value) VALUES($1,'custody',$2,$3)", original.Slot, []byte("custody-only"), []byte("value")); err != nil {
			return err
		}
		groups, err = m.MembershipGroups()
		if err != nil {
			return err
		}
		if groups[0].KeyRevision != previous+1 || len(groups[0].KeyFilterHead) != 0 {
			return fmt.Errorf("custody insertion bypassed membership fence")
		}
		if _, err := tx.tx.Exec(tx.ctx, "UPDATE "+leaf+" SET value=$1 WHERE slot=$2 AND bucket='custody' AND key=$3", []byte("changed"), original.Slot, []byte("custody-only")); err != nil {
			return err
		}
		groups, err = m.MembershipGroups()
		if err != nil {
			return err
		}
		if groups[0].KeyRevision != previous+1 {
			return fmt.Errorf("custody value-only update changed membership")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Remove this prototype step when constructing an actual older-schema fixture.
func removeMembershipFixture(t *testing.T, owner *pgx.Conn) {
	t.Helper()
	names := []string{"catalog_group_entries"}
	rows, err := owner.Query(ctx, "SELECT slot FROM sentry_cat.catalog_group_slots ORDER BY slot")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var slot int
		if err := rows.Scan(&slot); err != nil {
			t.Fatal(err)
		}
		names = append(names, fmt.Sprintf("group_data_%d", slot))
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, table := range names {
		for _, trigger := range []string{"group_keys_inserted", "group_keys_updated", "group_keys_deleted"} {
			if _, err := owner.Exec(ctx, "DROP TRIGGER "+pgx.Identifier{trigger}.Sanitize()+" ON sentry_cat."+pgx.Identifier{table}.Sanitize()); err != nil {
				t.Fatal(err)
			}
		}
	}
	prepare := strings.Replace(migrations[2].stmts[3], "CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)
	prepare = strings.ReplaceAll(prepare, "{{schema}}", "sentry_cat")
	if _, err := owner.Exec(ctx, prepare); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		"DROP FUNCTION sentry_cat.group_key_triggers(text)",
		"DROP FUNCTION sentry_cat.group_keys_inserted(),sentry_cat.group_keys_updated(),sentry_cat.group_keys_deleted()",
		"ALTER TABLE sentry_cat.catalog_groups DROP COLUMN key_revision,DROP COLUMN key_filter_head,DROP COLUMN value_revision",
		"DELETE FROM sentry_cat.schema_migrations WHERE version>=6",
	} {
		if _, err := owner.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
}
