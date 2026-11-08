package platform

import "testing"

func TestReviewCustodyConfigPrerequisitesAreCheckedWithoutState(t *testing.T) {
	good := func() *Config {
		cfg, err := LoadConfig(writeConfig(t, t.TempDir(), func(m map[string]any) {
			m["custody_runtime"] = "grouped-v1"
			m["group_retention"] = map[string]any{"bucket_seconds": 10, "raw_seconds": 20, "derived_seconds": 20, "journal_seconds": 600, "history_seconds": 180, "slots": 16, "max_records": 1000, "max_sources": 32, "max_protected_records": 128, "max_protected_bytes": 16 << 20}
			m["metadata"] = map[string]any{"journal": map[string]any{"retain_seconds": 600, "hard_cap_bytes": 1 << 30}}
			m["archive"] = map[string]any{"adapter": "local", "local": map[string]any{"dir": "archive"}, "keys": map[string]any{"provider": "local", "local_ring_dir": "ring"}, "experimental_indexed_work": true}
			m["catalog"] = map[string]any{"backend": "postgresql", "postgresql": map[string]any{"dsn_file": "never-read.dsn", "schema": "review"}}
		}))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	for name, mutate := range map[string]func(*Config){
		"unknown":              func(c *Config) { c.CustodyRuntime = "grouped-future" },
		"missing groups":       func(c *Config) { c.GroupRetention = nil },
		"missing metadata":     func(c *Config) { c.Metadata = nil },
		"missing archive":      func(c *Config) { c.Archive = nil },
		"missing indexed":      func(c *Config) { c.Archive.ExperimentalIndexedWork = false },
		"missing age":          func(c *Config) { c.Metadata.Journal.RetainSeconds = 0 },
		"negative age":         func(c *Config) { c.Metadata.Journal.RetainSeconds = -1 },
		"missing cap":          func(c *Config) { c.Metadata.Journal.HardCapBytes = 0 },
		"missing catalog":      func(c *Config) { c.Catalog = nil },
		"missing pg settings":  func(c *Config) { c.Catalog.PostgreSQL = nil },
		"three lanes":          func(c *Config) { c.Catalog.PostgreSQL.ExperimentalWriterLanes = 3 },
		"lower archive bound":  func(c *Config) { c.Archive.SegmentMaxRecords = 128 },
		"higher archive bound": func(c *Config) { c.Archive.SegmentMaxRecords = 512 },
	} {
		t.Run(name, func(t *testing.T) {
			c := good()
			mutate(c)
			validationErr := c.validateCustodyRuntime()
			if validationErr == nil {
				t.Fatal("invalid runtime accepted")
			}
			if _, err := OpenStore(c, nil); err == nil || err.Error() != validationErr.Error() {
				t.Fatal("OpenStore did not reject the invalid runtime before filesystem/catalog opening", err)
			}
		})
	}
	for _, lanes := range []int{0, 1} {
		for _, bound := range []int{0, 256} {
			c := good()
			c.Catalog.PostgreSQL.ExperimentalWriterLanes = lanes
			c.Archive.SegmentMaxRecords = bound
			if err := c.Validate(); err != nil {
				t.Fatal(lanes, bound, err)
			}
		}
	}
}
