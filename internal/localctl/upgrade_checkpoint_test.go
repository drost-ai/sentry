package localctl

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCatalogUpgradeCheckpointKeepsForwardFenceAndRejectsOtherRoot(t *testing.T) {
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	root, err := canonicalOperationRoot(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	u := catalogUpgrade{Format: catalogUpgradeFormat, Operation: "upgrade-op", Installation: p.Installation, Mode: p.Mode, Root: root, CandidateSHA: "candidate", CandidateSchema: 11, SchemaFloor: 10, TargetSHA: "target", HistorySHA: "history", MigrationStarted: true, OldStartForbidden: true, Phase: "migration_started"}
	if err := u.save(p); err != nil {
		t.Fatal(err)
	}
	got, err := loadCatalogUpgrade(p)
	if err != nil {
		t.Fatal(err)
	}
	if !got.OldStartForbidden || !got.MigrationStarted || got.SchemaFloor != 10 {
		t.Fatal("durable checkpoint lost irreversible start floor", got)
	}
	if info, err := os.Stat(upgradePath(p)); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("checkpoint not owner-only", info, err)
	}
	u.Root = filepath.Join(root, "other")
	if err := u.save(p); err == nil {
		t.Fatal("foreign root overwrote an active checkpoint")
	}
	got, err = loadCatalogUpgrade(p)
	if err != nil || got.Root != root {
		t.Fatal("refused write changed the original checkpoint", got, err)
	}
}
