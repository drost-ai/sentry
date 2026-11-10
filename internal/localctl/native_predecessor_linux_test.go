//go:build linux

package localctl

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/store"
)

func TestNativeUpgradeMigratesActualSchema27EvidenceAndIdentity(t *testing.T) {
	nativeUpgradeActualPredecessor(t, 27, 10)
}

func TestNativeUpgradeMigratesActualSchema28EvidenceAndIdentity(t *testing.T) {
	nativeUpgradeActualPredecessor(t, 28, 11)
}

func nativeUpgradeActualPredecessor(t *testing.T, oldStore, oldSQL int) {
	t.Helper()
	bins, seed := os.Getenv("SENTRY_UPGRADE_BIN_DIR"), os.Getenv(fmt.Sprintf("SENTRY_UPGRADE_SEED%d", oldStore))
	if bins == "" || seed == "" {
		t.Skip("explicit current Linux artifacts and actual predecessor seeder required")
	}
	p, db := nativePredecessorProfile(t, bins)
	t.Cleanup(func() {
		if err := Stop(p, io.Discard); err != nil {
			t.Error(err)
		}
	})
	input := struct{ Dir, KeyFile, Installation, OwnerDSN, RuntimeDSN, Schema string }{p.Layout().PlatformState, filepath.Join(p.Layout().SecretsPlatform, "platform.key"), p.Installation, db.OwnerDSN, db.RuntimeDSN, "sentry_upgrade"}
	path := filepath.Join(t.TempDir(), "old-seed.json")
	if err := os.WriteFile(path, renderJSON(input), 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := exec.Command(seed, path).CombinedOutput()
	if err != nil {
		t.Fatal("actual predecessor seed", err, string(raw))
	}
	var before struct {
		StoreVersion, CatalogVersion int
		CatalogID, EvidenceID        string
	}
	if err := json.Unmarshal(raw, &before); err != nil {
		t.Fatal(err)
	}
	if before.StoreVersion != oldStore || before.CatalogVersion != oldSQL || before.CatalogID == "" || !contract.ValidEvidenceID(before.EvidenceID) {
		t.Fatal("fixture was not produced by actual predecessor", before)
	}
	plan, err := BuildPlan(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(p, plan, io.Discard); err != nil {
		t.Fatal("real previous-schema Apply", err)
	}
	checkpoint, err := loadCatalogUpgrade(p)
	if err != nil || checkpoint == nil || checkpoint.CatalogID != before.CatalogID || checkpoint.SchemaFloor != pgcat.SchemaVersion || !checkpoint.OldStartForbidden {
		t.Fatal("migration lost identity or irreversible floor", checkpoint, err)
	}
	if err := Start(p, io.Discard); err != nil {
		t.Fatal("start migrated previous-schema catalog", err)
	}
	if err := Stop(p, io.Discard); err != nil {
		t.Fatal(err)
	}
	backend, err := pgcat.Open(context.Background(), pgcat.Options{DSN: db.RuntimeDSN, Schema: "sentry_upgrade", AllowInsecureLocal: true})
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(store.Options{Dir: input.Dir, KeyFile: input.KeyFile, Installation: p.Installation, Catalog: backend})
	if err != nil {
		backend.Close()
		t.Fatal(err)
	}
	if st.CatalogID() != before.CatalogID {
		st.Close()
		t.Fatal("Store identity changed")
	}
	record, _, err := st.RawRecord(before.EvidenceID)
	if err != nil || record.Identity.EvidenceID() != before.EvidenceID || record.HTTP.Request.RequestURI != "/legacy-upgrade" {
		st.Close()
		t.Fatal("predecessor evidence changed", err)
	}
	body, err := st.OpenBody(before.EvidenceID, contract.PartRequestBody)
	if err != nil {
		st.Close()
		t.Fatal(err)
	}
	data, readErr := io.ReadAll(body)
	closeErr := body.Close()
	if readErr != nil || closeErr != nil || string(data) != fmt.Sprintf("native-upgrade-schema%d-evidence", oldStore) {
		st.Close()
		t.Fatal("predecessor body changed", readErr, closeErr)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := Start(p, io.Discard); err != nil {
		t.Fatal("restart after actual migration verification", err)
	}
	t.Logf("real schema%d/SQL%d binary seeded encrypted HTTP evidence; native Apply migrated SQL%d, current Store%d retained identity/evidence/body and restarted", oldStore, oldSQL, pgcat.SchemaVersion, store.SchemaVersion)
}

func nativePredecessorProfile(t *testing.T, bins string) (*Profile, *pgtest.Database) {
	t.Helper()
	s := pgtest.Shared(t)
	db := s.NewDatabase(t)
	root := t.TempDir()
	source := os.Getenv("SENTRY_UPGRADE_PROFILE")
	if source == "" {
		source = filepath.Join("..", "..", "deploy", "native", "profile.json")
	}
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["installation"] = "upgrade-proof"
	doc["state_dir"] = "state"
	doc["bin_dir"] = bins
	address := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		a := l.Addr().String()
		l.Close()
		return a
	}
	doc["platform"].(map[string]any)["listen"] = address()
	doc["gateway"].(map[string]any)["listen"] = address()
	doc["fixture"].(map[string]any)["listen"] = address()
	doc["fixture"].(map[string]any)["introspection_listen"] = address()
	for name, dsn := range map[string]string{"owner.dsn": db.OwnerDSN, "runtime.dsn": db.RuntimeDSN} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(dsn), 0600); err != nil {
			t.Fatal(err)
		}
	}
	doc["catalog"] = map[string]any{"backend": "postgresql", "postgresql": map[string]any{"schema": "sentry_upgrade", "runtime_role": "sentry_runtime", "owner_dsn_file": "owner.dsn", "runtime_dsn_file": "runtime.dsn", "allow_insecure_local": true}}
	path := filepath.Join(root, "profile.json")
	if err := os.WriteFile(path, renderJSON(doc), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}

	return p, db
}
