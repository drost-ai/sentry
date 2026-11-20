package sizing

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/refprofile"
)

const (
	provisioningFormat         = "drost.sentry.reference-provisioning.v1"
	calibrationSeal            = "4a183d60faedee29625ec5951c547b350dadf2fed0d7f8d18b8652414dfebe71"
	referenceMixEvidenceSHA256 = "6d85a61b73677c7809f329398c20e541ca9fefbf9aa397ec7c2337234980a873"
	gib                        = uint64(1 << 30)
	mib                        = uint64(1 << 20)
	referenceArchiveHorizon    = uint64(86400)
)

// ProvisioningReview records operator attestations. The report can check
// the observations for contradictions and bind evidence digests supplied
// by the reviewer. It cannot verify policy enforcement on the host.
type ProvisioningReview struct {
	Profile                  string `json:"profile"`
	ReferenceMixSHA256       string `json:"reference_mix_sha256,omitempty"`
	WALUnpinnedSinglePrimary *bool  `json:"wal_unpinned_single_primary"`
	ArchiveAdapter           string `json:"archive_adapter,omitempty"`
	ArchiveExpiry            string `json:"archive_expiry,omitempty"`
	ArchiveHolds             string `json:"archive_holds,omitempty"`
	ArchivePolicySHA256      string `json:"archive_policy_sha256,omitempty"`
}

func (p *ProvisioningReview) validate() error {
	if p == nil {
		return nil
	}
	for _, digest := range []string{p.ReferenceMixSHA256, p.ArchivePolicySHA256} {
		if digest != "" && !isDigest(digest) {
			return errors.New("invalid provisioning evidence digest")
		}
	}
	if !slices.Contains([]string{"", refprofile.Name, "other"}, p.Profile) ||
		!slices.Contains([]string{"", "local", "external"}, p.ArchiveAdapter) ||
		!slices.Contains([]string{"", "assumed", "operator_reported_enforced", "disabled"}, p.ArchiveExpiry) ||
		!slices.Contains([]string{"", "assumed_within_horizon", "operator_reported_within_horizon", "extends_horizon"}, p.ArchiveHolds) {
		return errors.New("invalid provisioning review assumption")
	}
	return nil
}

// PhysicalAllocation names the role amounts and device layout evidenced by
// an accepted calibration. A shared reserve is charged once. DeviceGroups
// is the complete role partition, with distinct groups on distinct devices.
type PhysicalAllocation struct {
	Groups       []PhysicalAllocationGroup `json:"groups,omitempty"`
	DeviceGroups [][]string                `json:"device_groups"`
}

type PhysicalAllocationGroup struct {
	Roles        []string `json:"roles"`
	ReserveBytes uint64   `json:"reserve_bytes"`
}

type ReferenceProvisioning struct {
	Format                     string              `json:"format"`
	Status                     string              `json:"status"`
	Scope                      string              `json:"scope"`
	CalibrationManifest        string              `json:"calibration_manifest_sha256"`
	ReferenceMixEvidenceSHA256 string              `json:"reference_mix_evidence_sha256"`
	AllowancePercent           int                 `json:"allowance_percent"`
	DatabaseRoundingBytes      uint64              `json:"database_rounding_bytes"`
	ArchiveRateRounding        uint64              `json:"archive_rate_rounding_bytes_per_second"`
	RoleReserveBytes           map[string]uint64   `json:"role_reserve_bytes,omitempty"`
	PhysicalAllocation         *PhysicalAllocation `json:"physical_allocation,omitempty"`
	// This optional calibrated customer floor is distinct from a campaign
	// host's emergency storage reserve.
	MinimumDeviceFreeBytes  *uint64               `json:"minimum_device_free_bytes,omitempty"`
	ArchiveExampleBytes     *uint64               `json:"archive_retention_example_bytes"`
	ArchivePolicyAssessment string                `json:"archive_policy_assessment"`
	Measurements            ReferenceStorageFacts `json:"reference_measurements"`
	Devices                 *ProvisioningDevices  `json:"devices,omitempty"`
	Reasons                 []string              `json:"reasons"`
	ObservedMixAssessment   string                `json:"observed_mix_assessment"`
}

type ReferenceStorageFacts struct {
	CatalogPeakBytes                uint64  `json:"fitted_peak_database_bytes_excluding_wal"`
	WALObservedStoppedBytes         uint64  `json:"observed_stopped_crash_wal_allocated_bytes"`
	WALPeakOccupancyBytes           *uint64 `json:"aged_or_crash_peak_wal_allocated_bytes"`
	WALGenerationMeanBytesPerSecond uint64  `json:"fitted_highest_mean_wal_generated_bytes_per_second_rounded_up"`
	WALSoftTargetBytes              uint64  `json:"wal_soft_checkpoint_target_bytes"`
	WALExtraIntervalSeconds         uint64  `json:"wal_modeled_extra_checkpoint_interval_seconds"`
	ArchiveGrowthBytesPerSecond     uint64  `json:"archive_modeled_retained_growth_bytes_per_second"`
	ArchiveShortBytesPerSecond      uint64  `json:"archive_modeled_short_allocation_bytes_per_second"`
	ArchiveSustainedServiceCapacity *uint64 `json:"archive_maximum_sustained_service_bytes_per_second"`
	ArchiveHorizonSeconds           uint64  `json:"archive_example_retention_seconds"`
}

type ProvisioningDevices struct {
	InventoryAt          time.Time       `json:"inventory_at"`
	InventorySHA256      string          `json:"inventory_sha256"`
	InventoryStatus      string          `json:"inventory_status"`
	Scope                string          `json:"scope"`
	Filesystems          []DeviceReserve `json:"filesystems"`
	UnmappedReserveRoles []string        `json:"unmapped_reserve_roles"`
}

type DeviceReserve struct {
	Device                string   `json:"device"`
	Roles                 []string `json:"roles"`
	ReserveBytes          uint64   `json:"conditional_reserve_bytes"`
	AvailableBytes        uint64   `json:"inventory_available_bytes"`
	AdditionalBytesNeeded uint64   `json:"additional_bytes_if_allocated_in_full"`
}

func planReferenceProvisioning(report *Report, inventory *contract.StorageInventory) ReferenceProvisioning {
	facts := ReferenceStorageFacts{
		CatalogPeakBytes: 41876919987, WALObservedStoppedBytes: 17163182080,
		WALGenerationMeanBytesPerSecond: 16353431, WALSoftTargetBytes: 16 * gib, WALExtraIntervalSeconds: 900,
		ArchiveGrowthBytesPerSecond: 5 * mib, ArchiveShortBytesPerSecond: 8 * mib,
		ArchiveHorizonSeconds: referenceArchiveHorizon,
	}
	p := ReferenceProvisioning{
		Format: provisioningFormat, Status: "unassessed",
		Scope:               "illustrative fixed reserves for the capacity-4c8g-r1 synthetic workload and reference retention, with workload eligibility unestablished",
		CalibrationManifest: calibrationSeal, AllowancePercent: 25,
		ReferenceMixEvidenceSHA256: referenceMixEvidenceSHA256,
		DatabaseRoundingBytes:      4 * gib, ArchiveRateRounding: mib,
		ArchivePolicyAssessment: "unassessed", Measurements: facts,
		Reasons:               []string{"covers_only_the_named_storage_roles", "full_deployment_fit_unassessed"},
		ObservedMixAssessment: "unestablished",
	}
	a := report.Review.Provisioning
	if a == nil || a.Profile == "" || a.ReferenceMixSHA256 == "" {
		p.Reasons = append(p.Reasons, "reference_profile_or_workload_attestation_missing")
		return p
	}
	if a.Profile != refprofile.Name || report.Envelope == nil || report.Review.GrowthPercent == nil ||
		*report.Review.GrowthPercent != 0 ||
		!matchesReferenceLocalRetention(report.Review.Retention) || a.ArchiveAdapter != "local" ||
		(inventory != nil && incompatibleReferenceInventory(inventory)) {
		p.Status = "outside_scope"
		p.Reasons = append(p.Reasons, "observations_or_assumptions_outside_reference_scope")
		return p
	}

	p.ObservedMixAssessment = referenceObservedMix(report)
	switch p.ObservedMixAssessment {
	case "contradicts_reference_batch_shapes":
		p.Status = "outside_scope"
		p.Reasons = append(p.Reasons, "observed_kind_totals_contradict_reference_model")
		return p
	case "additional_exec_records_unresolved":
		p.Reasons = append(p.Reasons, "observed_exec_records_cannot_identify_reference_probes")
		return p
	}
	p.Status = "illustrative"
	p.Reasons = append(p.Reasons, "observed_counts_do_not_qualify_workload_eligibility")
	catalog := roundUp(ceilDiv(facts.CatalogPeakBytes*125, 100), p.DatabaseRoundingBytes)
	p.RoleReserveBytes = map[string]uint64{"postgresql_data": catalog}
	if a.WALUnpinnedSinglePrimary == nil {
		p.Reasons = append(p.Reasons, "unpinned_single_primary_wal_assumption_missing")
	} else if !*a.WALUnpinnedSinglePrimary {
		p.Reasons = append(p.Reasons, "wal_pinning_outside_modeled_reserve")
	} else {
		base := max(facts.WALSoftTargetBytes, facts.WALObservedStoppedBytes)
		extra := ceilDiv(facts.WALGenerationMeanBytesPerSecond*facts.WALExtraIntervalSeconds*125, 100)
		p.RoleReserveBytes["postgresql_wal"] = roundUp(base+extra, p.DatabaseRoundingBytes)
	}
	p.applyArchivePolicy(report.Review)
	if inventory != nil && inventory.Status != "unsupported_layout" {
		devices := referenceDeviceReserves(p.RoleReserveBytes, inventory)
		p.Devices = &devices
	} else if inventory != nil {
		p.Reasons = append(p.Reasons, "storage_inventory_reports_unsupported_layout")
	}
	return p
}

// The 765/s generator distributes base records to two producers every
// 250 ms. Its 95- and 96-record batches each contain ten sockets. The
// 715/813/906 per-mille cut points give 68/69 log fragments, 9/8 exits,
// and 8/9 execs respectively. An additional exec can be a qualification
// probe. Heartbeats are separate and neither extra counts as base load.
// Batch boundaries and probe identity cannot be established from the
// customer report's counted-at UTC totals.
func referenceObservedMix(r *Report) string {
	e := r.Envelope
	const incompatible = "contradicts_reference_batch_shapes"
	if e.Seconds <= 0 || e.SensorEvents == nil || e.SensorLogBytes == nil ||
		len(r.UncalibratedWorkloadClasses) != 0 ||
		slices.Contains(r.Reasons, "http_body_coverage_unresolved") ||
		e.HTTPArrivals.Total == 0 || e.HTTPArrivals.Total > uint64(e.Seconds)*refprofile.HTTPExchangesPerSecond ||
		e.HTTPCompleted != e.HTTPArrivals.Total {
		return incompatible
	}

	sockets := e.SensorKinds[contract.SensorSocket]
	batches := sockets / 10
	if batches == 0 || sockets%10 != 0 || batches > uint64(e.Seconds)*8 {
		return incompatible
	}
	logs := e.SensorKinds[contract.SensorLogFragment]
	if logs < 68*batches || logs > 69*batches || e.SensorLogBytes.Total != logs*900 {
		return incompatible
	}
	batchesOf96 := logs - 68*batches
	baseExec := 8*batches + batchesOf96
	execs := e.SensorKinds[contract.SensorProcessExec]
	if e.SensorKinds[contract.SensorProcessExit] != 9*batches-batchesOf96 ||
		execs < baseExec || 95*batches+batchesOf96 > uint64(e.Seconds)*refprofile.SensorRecordsPerSecond {
		return incompatible
	}
	if execs > baseExec {
		return "additional_exec_records_unresolved"
	}
	return "base_batch_shapes_consistent_eligibility_unestablished"
}

func matchesReferenceLocalRetention(r Retention) bool {
	ref := refprofile.Reference()
	return r.RawSeconds != nil && *r.RawSeconds == uint64(ref.GroupRetention.RawSeconds) &&
		r.DerivedSeconds != nil && *r.DerivedSeconds == uint64(ref.GroupRetention.DerivedSeconds) &&
		r.IncidentProtectionSeconds != nil && *r.IncidentProtectionSeconds == uint64(ref.IncidentProtectionSeconds)
}

func (p *ReferenceProvisioning) applyArchivePolicy(review Review) {
	a := review.Provisioning
	horizon := review.Retention.ArchiveSeconds
	enforcedExpiry := a.ArchiveExpiry == "operator_reported_enforced"
	enforcedHolds := a.ArchiveHolds == "operator_reported_within_horizon"
	switch {
	case horizon != nil && *horizon != referenceArchiveHorizon || a.ArchiveExpiry == "disabled" ||
		a.ArchiveHolds == "extends_horizon" || ((enforcedExpiry || enforcedHolds) && a.ArchivePolicySHA256 == ""):
		p.ArchivePolicyAssessment = "outside_scope_or_unbound_policy"
	case horizon == nil || a.ArchiveExpiry == "" || a.ArchiveHolds == "":
		p.ArchivePolicyAssessment = "expiry_or_hold_assumption_missing"
	default:
		bytes := p.Measurements.ArchiveGrowthBytesPerSecond * referenceArchiveHorizon
		p.ArchiveExampleBytes = &bytes
		p.ArchivePolicyAssessment = "assumed_expiry_or_holds"
		if enforcedExpiry && enforcedHolds {
			p.RoleReserveBytes["archive"] = bytes
			p.ArchivePolicyAssessment = "operator_reported_enforcement"
		}
	}
}

func ceilDiv(n, d uint64) uint64 { return (n + d - 1) / d }

func roundUp(n, multiple uint64) uint64 { return ceilDiv(n, multiple) * multiple }

// LoadStorageInventory reads the versioned drostctl snapshot. Device-role
// mappings are used as supplied by the local inventory, with no filesystem
// probe or allocation during reporting.
func LoadStorageInventory(path string, plan Plan) (*contract.StorageInventory, error) {
	if path == "" {
		return nil, nil
	}
	inventory, err := loadDocument[contract.StorageInventory](path)
	if err != nil {
		return nil, errors.New("read storage inventory")
	}
	if inventory.Format != contract.StorageInventoryFormat || inventory.Installation != plan.Installation ||
		inventory.At.IsZero() || !slices.Contains([]string{"measured", "insufficient", "unknown", "unsupported_layout"}, inventory.Status) {
		return nil, errors.New("storage inventory does not identify the plan installation and a supported snapshot")
	}
	devices := map[string]bool{}
	roleDevices := map[string]string{}
	for _, device := range inventory.Filesystems {
		if devices[device.Device] || !validDeviceID(device.Device) || device.AvailableBytes > device.TotalBytes {
			return nil, errors.New("storage inventory has an invalid or repeated filesystem")
		}
		devices[device.Device] = true
		for _, role := range device.Roles {
			if role == "" || roleDevices[role] != "" {
				return nil, errors.New("storage inventory assigns a role more than once")
			}
			roleDevices[role] = device.Device
		}
	}
	seen := map[string]bool{}
	for _, storage := range inventory.Paths {
		if storage.Role == "" || seen[storage.Role] {
			return nil, errors.New("storage inventory has an invalid or repeated role")
		}
		seen[storage.Role] = true
		device := roleDevices[storage.Role]
		switch storage.Status {
		case "measured", "unsupported_layout":
			if device == "" || device != storage.Device {
				return nil, errors.New("storage inventory device and role mapping disagree")
			}
		case "unknown", "external", "not_applicable":
			if device != "" || storage.Device != "" {
				return nil, errors.New("storage inventory assigns an unmeasured role")
			}
		default:
			return nil, errors.New("storage inventory has an unsupported role status")
		}
		delete(roleDevices, storage.Role)
	}
	if len(roleDevices) != 0 {
		return nil, errors.New("storage inventory filesystem lists a role without a matching path")
	}
	return &inventory, nil
}

func validDeviceID(value string) bool {
	major, minor, ok := strings.Cut(value, ":")
	if !ok {
		return false
	}
	for _, part := range []string{major, minor} {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return false
		}
	}
	return true
}

func incompatibleReferenceInventory(inventory *contract.StorageInventory) bool {
	for _, path := range inventory.Paths {
		if (path.Role == "postgresql_data" || path.Role == "postgresql_wal" || path.Role == "archive") &&
			(path.Status == "external" || path.Status == "not_applicable") {
			return true
		}
	}
	return false
}

func referenceDeviceReserves(roles map[string]uint64, inventory *contract.StorageInventory) ProvisioningDevices {
	result := ProvisioningDevices{
		InventoryAt: inventory.At, InventorySHA256: jsonDigest(inventory), InventoryStatus: inventory.Status,
		Scope:       "illustrative incremental allocation of the named scenario reserves in full onto the measured free space; existing product usage, uncovered roles and future changes require review",
		Filesystems: []DeviceReserve{}, UnmappedReserveRoles: []string{},
	}
	byDevice := map[string]*DeviceReserve{}
	remaining := make(map[string]uint64, len(roles))
	for role, bytes := range roles {
		remaining[role] = bytes
	}
	for _, entry := range inventory.Paths {
		bytes, planned := remaining[entry.Role]
		if !planned || entry.Status != "measured" {
			continue
		}
		row := byDevice[entry.Device]
		if row == nil {
			row = &DeviceReserve{Device: entry.Device}
			byDevice[entry.Device] = row
		}
		row.Roles = append(row.Roles, entry.Role)
		row.ReserveBytes += bytes
		delete(remaining, entry.Role)
	}
	for _, device := range inventory.Filesystems {
		if row := byDevice[device.Device]; row != nil {
			row.AvailableBytes = device.AvailableBytes
			if row.ReserveBytes > row.AvailableBytes {
				row.AdditionalBytesNeeded = row.ReserveBytes - row.AvailableBytes
			}
			slices.Sort(row.Roles)
			result.Filesystems = append(result.Filesystems, *row)
		}
	}
	slices.SortFunc(result.Filesystems, func(a, b DeviceReserve) int { return strings.Compare(a.Device, b.Device) })
	for role := range remaining {
		result.UnmappedReserveRoles = append(result.UnmappedReserveRoles, role)
	}
	slices.Sort(result.UnmappedReserveRoles)
	return result
}
