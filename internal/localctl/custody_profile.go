package localctl

import "errors"

const platformFeatureCustodyRuntime = "grouped_custody_runtime_v1"

func (p *Profile) validateCustodyRuntime() error {
	if p.CustodyRuntime == "" {
		return nil
	}
	if p.CustodyRuntime != "grouped-v1" {
		return errors.New("custody_runtime must be empty or grouped-v1")
	}
	if p.GroupRetention == nil || p.Metadata == nil || p.Archive == nil || p.postgres() == nil {
		return errors.New("grouped-v1 requires explicit group retention, metadata lifecycle, archive and PostgreSQL settings")
	}
	if p.Metadata.Journal.RetainSeconds < 1 || p.Metadata.Journal.HardCapBytes < 1 {
		return errors.New("grouped-v1 requires an explicit journal age horizon and admission cap")
	}
	return nil
}
