package platform

import (
	"errors"
	"time"

	"github.com/drost-ai/sentry/internal/store"
)

// GroupedCustodyV1 selects the single-writer grouped custody runtime. Selection
// does not qualify a host, retention window, provider or capacity claim.
const GroupedCustodyV1 = "grouped-v1"
const ConfigFeatureCustodyRuntime = "grouped_custody_runtime_v1"

// V2 retains ordinary custody rows and enables complete-frame publication.
// Eligible native revisions share the segment's transaction observation time.
const GroupedCustodyV2 = "grouped-v2"
const ConfigFeatureCustodyRuntimeV2 = "grouped_custody_runtime_v2"
const GroupedCustodyV3 = "grouped-v3"
const ConfigFeatureCustodyRuntimeV3 = "grouped_custody_runtime_v3"

// SealedCustodyV1 stores ordinary native custody as authenticated group
// membership/coverage. Selecting it is not a capacity or provider claim.
const SealedCustodyV1 = "sealed-v1"
const ConfigFeatureSealedCustodyV1 = "sealed_group_custody_runtime_v1"

func (c *Config) groupedCustodyRuntime() bool {
	return c.CustodyRuntime == GroupedCustodyV1 || c.CustodyRuntime == GroupedCustodyV2 || c.CustodyRuntime == GroupedCustodyV3 || c.CustodyRuntime == SealedCustodyV1
}

func (c *Config) validateCustodyRuntime() error {
	if c.GroupRetention != nil && c.GroupRetention.CustodyMode != "" && c.CustodyRuntime != SealedCustodyV1 {
		return errors.New("sealed-group custody runtime is not enabled without custody_runtime sealed-v1")
	}
	if c.CustodyRuntime == "" {
		return nil
	}
	if !c.groupedCustodyRuntime() {
		return errors.New("custody_runtime must be empty, grouped-v1, grouped-v2, grouped-v3 or sealed-v1")
	}
	if c.GroupRetention == nil || c.Metadata == nil || c.Archive == nil || !c.Archive.ExperimentalIndexedWork {
		return errors.New("grouped-v1 requires explicit group retention, metadata lifecycle and indexed archive settings")
	}
	if c.Metadata.Journal.RetainSeconds < 1 || c.Metadata.Journal.HardCapBytes < 1 {
		return errors.New("grouped-v1 requires an explicit journal age horizon and admission cap")
	}
	if c.Catalog == nil || c.Catalog.Backend != "postgresql" || c.Catalog.PostgreSQL == nil {
		return errors.New("grouped-v1 requires a PostgreSQL catalog")
	}
	if lanes := c.Catalog.PostgreSQL.ExperimentalWriterLanes; lanes != 0 && lanes != 1 {
		return errors.New("grouped-v1 uses one catalog writer")
	}
	if n := c.Archive.SegmentMaxRecords; n != 0 && n != 256 {
		return errors.New("grouped-v1 uses archive segments of at most 256 records")
	}
	if c.CustodyRuntime == SealedCustodyV1 && c.GroupRetention.CustodyMode != "" {
		if c.GroupRetention.CustodyMode != store.SealedGroupCustodyV1 {
			return errors.New("unknown sealed custody admission mode")
		}
		class := c.Archive.Class
		if class == "" {
			class = "routine"
		}
		bound := time.Duration(c.Archive.OverdueAfterSeconds) * time.Second
		if bound == 0 {
			bound = 10 * time.Minute
		}
		if c.GroupRetention.ArchiveClass != class || c.GroupRetention.CustodyOverdueAfter() != bound {
			return errors.New("sealed custody admission class and overdue bound must match the archive policy")
		}
	}
	return nil
}
