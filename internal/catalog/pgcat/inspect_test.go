package pgcat

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/pgtest"
)

func TestInspectionDoesNotAcquireOwnershipOrChangeLiveData(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	if err := b.Update(ctx, func(tx catalog.Tx) error {
		if err := tx.Put("meta", []byte("catalog_id"), []byte("ct_inspect_target")); err != nil {
			return err
		}
		return tx.Put("sentinel", []byte("key"), []byte("all bytes kept"))
	}); err != nil {
		t.Fatal(err)
	}
	o := MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}
	before := b.Describe()
	first, err := Inspect(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Inspect(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	if first.Current != SchemaVersion || first.NeedsMigration || !first.OwnerLeaseActive || first.RuntimeSessions == 0 || first.CatalogID != "ct_inspect_target" || first.TargetSHA256 != second.TargetSHA256 || len(first.TargetSHA256) != 64 {
		t.Fatal("wrong live readonly inspection", first, second)
	}
	if after := b.Describe(); after != before {
		t.Fatal("inspection changed backend ownership", before, after)
	}
	if first.OwnerGeneration != second.OwnerGeneration {
		t.Fatal("inspection advanced generation")
	}
	if err := b.View(ctx, func(tx catalog.Tx) error {
		v, err := tx.Get("sentinel", []byte("key"))
		if err == nil && !bytes.Equal(v, []byte("all bytes kept")) {
			t.Fatal("inspection changed data")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(first)
	if bytes.Contains(encoded, []byte(db.OwnerDSN)) || bytes.Contains(encoded, []byte(db.RuntimeDSN)) {
		t.Fatal("inspection exposed a DSN")
	}
}

func TestInspectionReportsFreshSchemaWithoutCreatingIt(t *testing.T) {
	db := pgtest.Shared(t).NewDatabase(t)
	o := MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_fresh", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}
	r, err := Inspect(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	if !r.NeedsMigration || r.Current != 0 || r.OwnerLeaseActive || r.OwnerGeneration != 0 || r.CatalogID != "" {
		t.Fatal("fresh preflight created or invented state", r)
	}
	if _, err := Inspect(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_other", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
		t.Fatal(err)
	}
	other, _ := Inspect(ctx, MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_other", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true})
	if r.TargetSHA256 == other.TargetSHA256 {
		t.Fatal("different schema targets share checkpoint binding")
	}
}

func TestInspectionDistinguishesRestoreHistoryWithinSameCatalog(t *testing.T) {
	_, db := setup(t)
	b := open(t, db)
	defer b.Close()
	put := func(history string) {
		t.Helper()
		if err := b.Update(ctx, func(tx catalog.Tx) error {
			for key, value := range map[string]string{"catalog_id": "ct_fixed_catalog", "installation": "same-installation", "restore_points": history} {
				if err := tx.Put("meta", []byte(key), []byte(value)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	o := MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}
	put("history-a")
	a, err := Inspect(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	put("history-b")
	c, err := Inspect(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	if a.Installation != "same-installation" || a.CatalogID != c.CatalogID || a.TargetSHA256 != c.TargetSHA256 || a.HistorySHA256 == c.HistorySHA256 || len(c.HistorySHA256) != 64 {
		t.Fatal("resumable checkpoint cannot distinguish restored history", a, c)
	}
}

func TestInspectionRequiresMatchingRuntimeTargetAndRole(t *testing.T) {
	_, db := setup(t)
	o := MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}
	if _, err := InspectBinding(ctx, o, db.RuntimeDSN); err != nil {
		t.Fatal(err)
	}
	_, other := setup(t)
	if _, err := InspectBinding(ctx, o, other.RuntimeDSN); err == nil {
		t.Fatal("different runtime target accepted")
	}
	if _, err := InspectBinding(ctx, o, db.OwnerDSN); err == nil {
		t.Fatal("owner credential accepted as runtime role")
	}
}

func TestInspectionAllowsOwnerGrantRepairWithoutRuntimeDataPrivilege(t *testing.T) {
	s, db := setup(t)
	o := MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_cat", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}
	s.Super(t, db.Name, "REVOKE SELECT ON sentry_cat.catalog_entries FROM sentry_runtime", "REVOKE USAGE ON SCHEMA sentry_cat FROM sentry_runtime")
	r, err := InspectBinding(ctx, o, db.RuntimeDSN)
	if err != nil || r.NeedsMigration || r.RuntimeMetadataReadable {
		t.Fatal("grant repair blocked by missing runtime privileges", r, err)
	}
	if _, err := Migrate(ctx, o); err != nil {
		t.Fatal(err)
	}
	after, err := InspectBinding(ctx, o, db.RuntimeDSN)
	if err != nil || !after.RuntimeMetadataReadable || after.OwnerGeneration != r.OwnerGeneration || after.Current != r.Current {
		t.Fatal("same-schema grant refresh changed ownership/schema", r, after, err)
	}
}
func TestInspectionAllowsFreshOwnedSchemaWithoutRuntimeUsage(t *testing.T) {
	s := pgtest.Shared(t)
	db := s.NewDatabase(t)
	s.Super(t, db.Name, "CREATE SCHEMA sentry_empty AUTHORIZATION sentry_owner")
	o := MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_empty", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}
	before, err := InspectBinding(ctx, o, db.RuntimeDSN)
	if err != nil || before.Current != 0 {
		t.Fatal(before, err)
	}
	if _, err := Migrate(ctx, o); err != nil {
		t.Fatal(err)
	}
	after, err := InspectBinding(ctx, o, db.RuntimeDSN)
	if err != nil || after.TargetSHA256 != before.TargetSHA256 || !after.RuntimeMetadataReadable {
		t.Fatal(after, err)
	}
}
