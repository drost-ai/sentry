package platform_test

import (
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
	"strings"
	"testing"
)

func TestReviewPersistedUnsupportedSealedModeCannotBypassPlatformGate(t *testing.T) {
	c := &store.GroupRetention{BucketSeconds: 10, RawSeconds: 20, DerivedSeconds: 20, JournalSeconds: 600, HistorySeconds: 180, Slots: 16, MaxRecords: 1000, MaxSources: 32, MaxProtectedRecords: 128, MaxProtectedBytes: 16 << 20}
	e := testenv.Start(t, testenv.Options{NoGateway: true, GroupRetention: c})
	e.StopPlatform()
	st, err := platform.OpenStore(e.PlatformCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	sealed := *c
	sealed.CustodyMode = store.SealedGroupCustodyV1
	sealed.ArchiveClass = "standard"
	if err := st.ConfigureEvidenceGroups(sealed); err != nil {
		st.Close()
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	e.PlatformCfg.GroupRetention = nil
	// Omission is supported: Store persists/reloads its admission configuration.
	p, err := platform.Open(e.PlatformCfg, nil)
	if err == nil {
		defer p.Close()
		got := p.Store.GroupRetention()
		t.Fatalf("platform accepted persisted unsupported sealed admission with omitted config: %+v", got)
	}
	if !strings.Contains(err.Error(), "sealed-group custody runtime is not enabled") {
		t.Fatal("refused for unrelated reason", err)
	}
}
