package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

func TestProtectedCopyOfflineRecoveryRefusesLiveCatalog(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "secrets"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := seal.GenerateKeyFile(filepath.Join(dir, "secrets/platform.key"), "evidence"); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(writeConfig(t, dir, nil))
	if err != nil {
		t.Fatal(err)
	}
	st, err := OpenStore(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id := contract.EvidenceIdentity{Installation: cfg.Installation, Target: "app", Producer: "sensor", Epoch: "1234567890abcdef", Sequence: 1}.EvidenceID()
	if _, err := InspectProtectedCopy(cfg, id); err == nil {
		t.Fatal("inspection opened a live catalog")
	}
	cfg.Archive = &ArchiveConfig{}
	req := archive.ProtectedCopyRetry{Format: "drost.sentry.protected-copy-retry.v1", CatalogID: st.CatalogID(), History: "original", EvidenceID: id, Group: "eg_0000000000000001", SegmentID: contract.NewID("sg"), VersionID: "version-1", Revision: 1, ExpectedLimit: 8, Reason: "repair the conflicting writer"}
	if _, err := RetryProtectedCopy(cfg, req); err == nil || !strings.Contains(err.Error(), "lock") {
		t.Fatal("recovery did not refuse catalog ownership", err)
	}
}
