package localctl

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func upgradeTestProfile(t *testing.T) *Profile {
	t.Helper()
	p, err := LoadProfile(writeCustomerProfile(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	p.Catalog = &CatalogProfile{Backend: "postgresql", PostgreSQL: &PostgreSQLProfile{Schema: "sentry", RuntimeRole: "runtime"}}
	if err := os.MkdirAll(p.Layout().Root, 0700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUpgradeSameSchemaDoesNotCaptureOrStopPlatform(t *testing.T) {
	p := upgradeTestProfile(t)
	migrations := 0
	u, err := prepareCatalogUpgrade(p, "reviewed", upgradeDriver{Inspect: func() (upgradeInspection, error) {
		return upgradeInspection{Installation: p.Installation, Current: 11, Supported: 11, TargetSHA: "target", HistorySHA: "history", CatalogID: "ct_aaaaaaaaaaaaaaaaaaaaaaaaaa"}, nil
	}, Capture: func() (*pidRecord, string, bool, error) {
		t.Fatal("same schema captured/stopped runtime")
		return nil, "", false, nil
	}, Migrate: func() error { migrations++; return nil }})
	if err != nil || u != nil || migrations != 1 {
		t.Fatal(u, err, migrations)
	}
	if _, err := os.Stat(upgradePath(p)); !os.IsNotExist(err) {
		t.Fatal("same-schema operation created a stop checkpoint", err)
	}
}

func TestUpgradePersistsIntentAndRecoversLostMigrationResponse(t *testing.T) {
	p := upgradeTestProfile(t)
	version := 10
	stops := 0
	calls := 0
	lost := errors.New("migration response lost")
	d := upgradeDriver{CandidateSHA: "candidate", ConfigSHA: "config", SecretRefsSHA: "refs", Inspect: func() (upgradeInspection, error) {
		return upgradeInspection{Installation: p.Installation, Current: version, Supported: 11, NeedsMigration: version < 11, TargetSHA: "target", HistorySHA: "history", CatalogID: "ct_aaaaaaaaaaaaaaaaaaaaaaaaaa"}, nil
	}, Capture: func() (*pidRecord, string, bool, error) { return nil, "exact-owned-container", true, nil }, Stop: func(u *catalogUpgrade) error {
		current, err := loadCatalogUpgrade(p)
		if err != nil {
			return err
		}
		if current.Phase != "stop_intent" || current.OldContainer != "exact-owned-container" {
			t.Fatal("signal preceded durable stop intent", current)
		}
		stops++
		return nil
	}, Migrate: func() error {
		current, err := loadCatalogUpgrade(p)
		if err != nil {
			return err
		}
		if !current.OldStartForbidden || !current.MigrationStarted {
			t.Fatal("migration preceded forward-only start fence", current)
		}
		calls++
		version = 11
		if calls == 1 {
			return lost
		}
		return nil
	}}
	d.ContainerWitness = func(id string) (*ownedContainer, error) {
		return &ownedContainer{Format: containerWitnessFormat, ID: id, Image: "image", Created: "created", Witness: "canonical"}, nil
	}
	if _, err := prepareCatalogUpgrade(p, "reviewed", d); !errors.Is(err, lost) {
		t.Fatal("lost response not preserved", err)
	}
	u, err := loadCatalogUpgrade(p)
	if err != nil || !u.OldStartForbidden || u.Phase != "migration_started" {
		t.Fatal("failed command discarded irreversible intent", u, err)
	}
	u, err = prepareCatalogUpgrade(p, "reviewed", d)
	if err != nil || u.Phase != "migrated" || u.SchemaFloor != 11 || u.ArtifactsReady || stops != 1 {
		t.Fatal("up-to-date schema bypassed unfinished operation", u, err, stops)
	}
	d.CandidateSHA = "old-or-other-candidate"
	if _, err := prepareCatalogUpgrade(p, "reviewed", d); err == nil {
		t.Fatal("unfinished upgrade accepted another artifact")
	}
}

func TestUpgradeCheckpointFailurePreventsAnyStop(t *testing.T) {
	p := upgradeTestProfile(t)
	if err := os.Mkdir(upgradePath(p), 0700); err != nil {
		t.Fatal(err)
	}
	stopped := false
	_, err := prepareCatalogUpgrade(p, "reviewed", upgradeDriver{Inspect: func() (upgradeInspection, error) {
		return upgradeInspection{Installation: p.Installation, Current: 10, Supported: 11, NeedsMigration: true, TargetSHA: "target", HistorySHA: "history"}, nil
	}, Capture: func() (*pidRecord, string, bool, error) { return nil, "owned", true, nil }, Stop: func(*catalogUpgrade) error { stopped = true; return nil }})
	if err == nil || stopped {
		t.Fatal("unwritable checkpoint allowed stop", err, stopped)
	}
}

func TestProfileOperationLockSerializesAliasesAndRejectsSymlink(t *testing.T) {
	p := upgradeTestProfile(t)
	unlock, err := lockProfileOperation(p)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := lockProfileOperation(p); err == nil {
		other()
		t.Fatal("parallel operation acquired installation lock")
	}
	unlock()
	lock := p.Layout().Root + ".operation.lock"
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(p.Layout().Root, "owned.json"), lock); err != nil {
		t.Fatal(err)
	}
	if unlock, err := lockProfileOperation(p); err == nil {
		unlock()
		t.Fatal("symlink lock accepted")
	}
}

func TestProfileOperationRefusesSymlinkRootAlias(t *testing.T) {
	p := upgradeTestProfile(t)
	unlock, err := lockProfileOperation(p)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	alias := filepath.Join(p.Dir(), "alias-state")
	if err := os.Symlink(p.Layout().Root, alias); err != nil {
		t.Fatal(err)
	}
	other := *p
	other.StateDir = "alias-state"
	if unlock, err := lockProfileOperation(&other); err == nil {
		unlock()
		t.Fatal("symlink alias acquired independent authority over owned root")
	}
}

func TestUpgradeDependencyFailurePreventsStopAndMigration(t *testing.T) {
	p := upgradeTestProfile(t)
	failed := errors.New("archive key unavailable")
	_, err := prepareCatalogUpgrade(p, "reviewed", upgradeDriver{
		Inspect: func() (upgradeInspection, error) {
			return upgradeInspection{Installation: p.Installation, Current: 10, Supported: 11, NeedsMigration: true, TargetSHA: "target", HistorySHA: "history"}, nil
		},
		Preflight: func() error { return failed },
		Capture: func() (*pidRecord, string, bool, error) {
			t.Fatal("dependency failure reached process capture")
			return nil, "", false, nil
		},
		Stop:    func(*catalogUpgrade) error { t.Fatal("dependency failure stopped runtime"); return nil },
		Migrate: func() error { t.Fatal("dependency failure reached migration"); return nil },
	})
	if !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if _, err := os.Stat(upgradePath(p)); !os.IsNotExist(err) {
		t.Fatal("failed dependency check created upgrade intent", err)
	}
}
