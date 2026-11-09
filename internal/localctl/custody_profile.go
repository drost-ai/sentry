package localctl

import (
	"errors"
	"time"
)

const platformFeatureCustodyRuntime = "grouped_custody_runtime_v1"
const platformFeatureCustodyRuntimeV2 = "grouped_custody_runtime_v2"
const platformFeatureCustodyRuntimeV3 = "grouped_custody_runtime_v3"
const platformFeatureSealedCustodyV1 = "sealed_group_custody_runtime_v1"

func (p *Profile) groupedCustodyRuntime() bool {
	return p.CustodyRuntime == "grouped-v1" || p.CustodyRuntime == "grouped-v2" || p.CustodyRuntime == "grouped-v3" || p.CustodyRuntime == "sealed-v1"
}

func (p *Profile) custodyRuntimeFeature() string {
	if p.CustodyRuntime == "sealed-v1" {
		return platformFeatureSealedCustodyV1
	}
	if p.CustodyRuntime == "grouped-v3" {
		return platformFeatureCustodyRuntimeV3
	}
	if p.CustodyRuntime == "grouped-v2" {
		return platformFeatureCustodyRuntimeV2
	}
	return platformFeatureCustodyRuntime
}

func (p *Profile) validateCustodyRuntime() error {
	if p.GroupRetention != nil && p.GroupRetention.CustodyMode != "" && p.CustodyRuntime != "sealed-v1" {
		return errors.New("sealed custody admission requires custody_runtime sealed-v1")
	}
	if p.CustodyRuntime == "" {
		return nil
	}
	if !p.groupedCustodyRuntime() {
		return errors.New("custody_runtime must be empty, grouped-v1, grouped-v2, grouped-v3 or sealed-v1")
	}
	if p.GroupRetention == nil || p.Metadata == nil || p.Archive == nil || p.postgres() == nil {
		return errors.New("grouped-v1 requires explicit group retention, metadata lifecycle, archive and PostgreSQL settings")
	}
	if p.Metadata.Journal.RetainSeconds < 1 || p.Metadata.Journal.HardCapBytes < 1 {
		return errors.New("grouped-v1 requires an explicit journal age horizon and admission cap")
	}
	if p.CustodyRuntime == "sealed-v1" && p.GroupRetention.CustodyMode != "" {
		bound := time.Duration(p.Archive.OverdueAfterSeconds) * time.Second
		if bound == 0 {
			bound = 10 * time.Minute
		}
		if p.GroupRetention.CustodyMode != "sealed-v1" || p.GroupRetention.ArchiveClass != "routine" || p.GroupRetention.CustodyOverdueAfter() != bound {
			return errors.New("sealed custody admission must match the routine archive class and overdue bound")
		}
	}
	return nil
}
