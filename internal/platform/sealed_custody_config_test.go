package platform

import (
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
)

func TestSealedRuntimePolicyAndStoredModeSelection(t *testing.T) {
	good := func() *Config {
		return &Config{CustodyRuntime: SealedCustodyV1, GroupRetention: &store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: "routine"}, Metadata: &retention.MetadataConfig{Journal: store.JournalLimits{RetainSeconds: 600, HardCapBytes: 1 << 30}}, Archive: &ArchiveConfig{ExperimentalIndexedWork: true}, Catalog: &CatalogConfig{Backend: "postgresql", PostgreSQL: &PostgreSQLConfig{}}}
	}
	if err := good().validateCustodyRuntime(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []func(*Config){func(c *Config) { c.CustodyRuntime = GroupedCustodyV3 }, func(c *Config) { c.GroupRetention.ArchiveClass = "other" }, func(c *Config) { c.GroupRetention.CustodyOverdueNanos = int64(time.Minute) }} {
		c := good()
		f(c)
		if err := c.validateCustodyRuntime(); err == nil {
			t.Fatal("inconsistent mode/policy composition accepted")
		}
	}
	c := good()
	c.GroupRetention.CustodyMode = ""
	c.GroupRetention.ArchiveClass = ""
	if err := c.validateCustodyRuntime(); err != nil {
		t.Fatal("explicitly disabled new admission prevented stored reader runtime", err)
	}
}
