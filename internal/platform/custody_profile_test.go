package platform

import (
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"testing"
)

func TestCustodyRuntimeRejectsUnsupportedCompositionBeforeOpen(t *testing.T) {
	good := func() *Config {
		return &Config{CustodyRuntime: GroupedCustodyV1, GroupRetention: &store.GroupRetention{}, Metadata: &retention.MetadataConfig{Journal: store.JournalLimits{RetainSeconds: 600, HardCapBytes: 1 << 30}}, Archive: &ArchiveConfig{ExperimentalIndexedWork: true}, Catalog: &CatalogConfig{Backend: "postgresql", PostgreSQL: &PostgreSQLConfig{}}}
	}
	for _, mutate := range []func(*Config){func(c *Config) { c.CustodyRuntime = "unknown" }, func(c *Config) { c.GroupRetention = nil }, func(c *Config) { c.Metadata = nil }, func(c *Config) { c.Archive = nil }, func(c *Config) { c.Archive.ExperimentalIndexedWork = false }, func(c *Config) { c.Catalog.Backend = "bbolt" }, func(c *Config) { c.Catalog.PostgreSQL.ExperimentalWriterLanes = 3 }, func(c *Config) { c.Archive.SegmentMaxRecords = 1024 }} {
		c := good()
		mutate(c)
		if _, err := OpenStore(c, nil); err == nil {
			t.Fatal("invalid composition reached catalog mutation")
		}
	}
	if err := good().validateCustodyRuntime(); err != nil {
		t.Fatal(err)
	}
	if err := (&Config{}).validateCustodyRuntime(); err != nil {
		t.Fatal("default changed", err)
	}
}
