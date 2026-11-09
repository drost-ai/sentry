package platform

import "errors"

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

func (c *Config) groupedCustodyRuntime() bool {
	return c.CustodyRuntime == GroupedCustodyV1 || c.CustodyRuntime == GroupedCustodyV2 || c.CustodyRuntime == GroupedCustodyV3
}

func (c *Config) validateCustodyRuntime() error {
	if c.GroupRetention != nil && c.GroupRetention.CustodyMode != "" {
		return errors.New("sealed-group custody runtime is not enabled by this build")
	}
	if c.CustodyRuntime == "" {
		return nil
	}
	if !c.groupedCustodyRuntime() {
		return errors.New("custody_runtime must be empty, grouped-v1, grouped-v2 or grouped-v3")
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
	return nil
}
