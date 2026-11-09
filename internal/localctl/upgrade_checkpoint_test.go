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

func TestLegacyIncompleteContainerWitnessPreservesCheckpointAndFloor(t *testing.T) {
	for _, phase := range []string{"stop_intent", "migration_started"} {
		t.Run(phase, func(t *testing.T) {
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
			migrated := phase == "migration_started"
			u := catalogUpgrade{Format: catalogUpgradeFormat, Operation: "old-op", Installation: p.Installation, Mode: p.Mode, Root: root, CandidateSHA: "candidate", CandidateSchema: 12, SchemaFloor: 11, TargetSHA: "target", HistorySHA: "history", OldContainer: "legacy-id", ContainerWitness: &ownedContainer{ID: "legacy-id", Image: "image", Created: "created", Witness: "old-order-digest"}, Phase: phase, MigrationStarted: migrated, OldStartForbidden: migrated}
			if err := u.save(p); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(upgradePath(p))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := loadCatalogUpgrade(p); err == nil {
				t.Fatal("legacy stop authority accepted")
			}
			after, err := os.ReadFile(upgradePath(p))
			if err != nil || string(after) != string(before) {
				t.Fatal("refusal modified checkpoint or floor", err)
			}
			u.Phase = "complete"
			u.MigrationStarted = true
			u.OldStartForbidden = true
			if err := u.save(p); err != nil {
				t.Fatal(err)
			}
			got, err := loadCatalogUpgrade(p)
			if err != nil || got.SchemaFloor != 11 {
				t.Fatal("completed legacy floor could not be retained", got, err)
			}
		})
	}
}
