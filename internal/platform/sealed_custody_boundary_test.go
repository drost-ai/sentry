package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
)

func TestIncompleteSealedRuntimeRefusesPersistedModeAfterAdmissionDisabled(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "secrets"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := seal.GenerateKeyFile(filepath.Join(dir, "secrets/platform.key"), "test"); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(writeConfig(t, dir, nil))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(store.Options{Dir: cfg.Path(cfg.StateDir), KeyFile: cfg.Path(cfg.KeyFile), Installation: cfg.Installation})
	if err != nil {
		t.Fatal(err)
	}
	groups := store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: "standard", JournalSeconds: 10, HistorySeconds: 10, BucketSeconds: 1, RawSeconds: 2, DerivedSeconds: 3, Slots: 64, MaxRecords: 100, MaxSources: 4, MaxProtectedRecords: 32, MaxProtectedBytes: 4 << 20}
	if err := st.ConfigureEvidenceGroups(groups); err != nil {
		t.Fatal(err)
	}
	groups.CustodyMode = ""
	groups.ArchiveClass = ""
	if err := st.ConfigureEvidenceGroups(groups); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := OpenStore(cfg, nil)
	if got != nil {
		got.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "sealed-group custody runtime is not enabled") {
		t.Fatal("persisted structural semantics escaped explicit-config validation", err)
	}
}
