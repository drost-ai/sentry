// Package sizingcontract defines the observation sizing documents shared by
// the installer and the isolated sizing runtime.
package sizingcontract

import (
	"encoding/json"
	"time"

	"github.com/drost-ai/sentry/internal/refprofile"
)

const (
	PlanFormat   = "drost.sentry.sizing-collection-plan.v1"
	ReviewFormat = "drost.sentry.sizing-review.v1"
	ReportFormat = "drost.sentry.sizing-report.v1"

	DocumentMaxBytes = 1 << 20
)

// ReportRequest asks the storage-owning runtime to recreate a report at a
// fixed clock. The review and inventory use their original strict decoders.
type ReportRequest struct {
	Plan        Plan            `json:"plan"`
	Review      json.RawMessage `json:"review"`
	Inventory   json.RawMessage `json:"inventory,omitempty"`
	GeneratedAt time.Time       `json:"generated_at"`
}

type Plan struct {
	Format       string  `json:"format"`
	Installation string  `json:"installation"`
	StartUnix    int64   `json:"start_unix"`
	Days         int     `json:"days"`
	Sources      []Input `json:"sources"`
}

type Input struct {
	ID           string        `json:"id"`
	Directory    string        `json:"directory,omitempty"`
	ConfigSHA256 string        `json:"config_sha256"`
	Gateway      *GatewayScope `json:"gateway,omitempty"`
	Sensor       *SensorScope  `json:"sensor,omitempty"`
}

type GatewayScope struct {
	Target string `json:"target"`
	Route  string `json:"route_id"`
}

type SensorScope struct {
	Cluster string          `json:"cluster"`
	NodeUID string          `json:"node_uid,omitempty"`
	Sources []SensorBinding `json:"sources"`
}

type SensorBinding struct {
	Target string `json:"target"`
	Plane  string `json:"plane"`
	Source string `json:"source"`
}

type Review struct {
	Format             string                     `json:"format"`
	RepresentativeDays []string                   `json:"representative_days"`
	GrowthPercent      *uint64                    `json:"growth_percent"`
	UnmeasuredPeaks    *bool                      `json:"unmeasured_peaks"`
	Retention          Retention                  `json:"retention"`
	Provisioning       *ProvisioningReview        `json:"reference_provisioning,omitempty"`
	AcceptedFit        *AcceptedFitWorkloadReview `json:"accepted_fit,omitempty"`
}

// AcceptedFitWorkloadReview records the operator's local review of
// workload characteristics outside the observation counters.
type AcceptedFitWorkloadReview struct {
	CalibrationSHA256   string `json:"calibration_sha256"`
	WorkloadSHA256      string `json:"workload_sha256"`
	LocalEvidenceSHA256 string `json:"local_evidence_sha256"`
}

type Retention struct {
	RawSeconds                *uint64 `json:"raw_seconds"`
	DerivedSeconds            *uint64 `json:"derived_seconds"`
	ArchiveSeconds            *uint64 `json:"archive_seconds"`
	IncidentProtectionSeconds *uint64 `json:"incident_protection_seconds"`
}

type ProvisioningReview struct {
	Profile                  string `json:"profile"`
	ReferenceMixSHA256       string `json:"reference_mix_sha256,omitempty"`
	WALUnpinnedSinglePrimary *bool  `json:"wal_unpinned_single_primary"`
	ArchiveAdapter           string `json:"archive_adapter,omitempty"`
	ArchiveExpiry            string `json:"archive_expiry,omitempty"`
	ArchiveHolds             string `json:"archive_holds,omitempty"`
	ArchivePolicySHA256      string `json:"archive_policy_sha256,omitempty"`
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

type Report struct {
	GeneratedAt                 time.Time             `json:"generated_at"`
	LatestSnapshotUnix          int64                 `json:"latest_snapshot_unix,omitempty"`
	Format                      string                `json:"format"`
	Installation                string                `json:"installation"`
	PlanSHA256                  string                `json:"plan_sha256"`
	ReviewSHA256                string                `json:"review_sha256"`
	StartUnix                   int64                 `json:"start_unix"`
	EndUnix                     int64                 `json:"end_unix"`
	Review                      Review                `json:"review"`
	Calibration                 Calibration           `json:"calibration"`
	SensorDeployment            string                `json:"sensor_deployment"`
	TimeBasis                   TimeBasis             `json:"time_basis"`
	Days                        []DayCoverage         `json:"days"`
	CompleteRepresentativeDays  int                   `json:"complete_representative_days"`
	Observed                    Totals                `json:"observed_window_totals"`
	Envelope                    *Envelope             `json:"representative_envelope"`
	ReferenceRates              []RateCheck           `json:"reference_rate_checks,omitempty"`
	RetentionAssessment         string                `json:"retention_assessment"`
	Storage                     StorageEstimate       `json:"storage"`
	ReferenceProvisioning       ReferenceProvisioning `json:"reference_provisioning"`
	ObserverCost                *uint64               `json:"observer_cost_ns_per_exchange"`
	UncalibratedWorkloadClasses []string              `json:"uncalibrated_workload_classes,omitempty"`
	Verdict                     string                `json:"verdict"`
	AcceptedFit                 *AcceptedFitReport    `json:"accepted_fit,omitempty"`
	Reasons                     []string              `json:"reasons"`
}

// AcceptedFitReport binds the reusable calibration to local reviewed inputs.
type AcceptedFitReport struct {
	CalibrationSHA256              string `json:"calibration_sha256"`
	Scope                          string `json:"scope"`
	HostTuple                      string `json:"host_tuple"`
	QualificationReleaseSHA256     string `json:"qualification_release_sha256"`
	FitReceiptSHA256               string `json:"fit_receipt_sha256"`
	HoldoutReceiptSHA256           string `json:"holdout_receipt_sha256"`
	WorkloadSHA256                 string `json:"workload_sha256"`
	LocalWorkloadEvidenceSHA256    string `json:"local_workload_evidence_sha256"`
	CapturePlanSHA256              string `json:"capture_plan_sha256"`
	PlacementSHA256                string `json:"placement_sha256"`
	HostSupportDecisionSHA256      string `json:"host_support_decision_sha256,omitempty"`
	BackupSourceScan               string `json:"backup_source_scan,omitempty"`
	PostgresBackupTempReserveBytes uint64 `json:"postgresql_backup_temp_reserve_bytes,omitempty"`
}

type TimeBasis struct {
	Alignment    string `json:"alignment"`
	HTTPArrivals string `json:"http_arrivals"`
	HTTPBodies   string `json:"http_bodies"`
	Sensor       string `json:"sensor,omitempty"`
}

type DayCoverage struct {
	Date           string           `json:"date"`
	Representative bool             `json:"representative"`
	Complete       bool             `json:"complete"`
	Sources        []SourceCoverage `json:"sources"`
}

type SourceCoverage struct {
	InputID                   string `json:"input_id"`
	Target                    string `json:"target"`
	Route                     string `json:"route_id,omitempty"`
	Plane                     string `json:"plane,omitempty"`
	Source                    string `json:"source"`
	ExpectedMinutes           int    `json:"expected_minutes"`
	CompleteMinutes           int    `json:"complete_minutes"`
	QuietMinutes              int    `json:"quiet_minutes"`
	InFlightOnlyMinutes       int    `json:"in_flight_only_minutes"`
	HTTPBodyUnresolvedMinutes int    `json:"http_body_unresolved_minutes"`
	MissingMinutes            int    `json:"missing_minutes"`
	UnavailableMinutes        int    `json:"unavailable_minutes"`
	ProviderUncertainMinutes  int    `json:"provider_uncertain_minutes"`
	LegacyMinutes             int    `json:"legacy_minutes"`
	PartialMinutes            int    `json:"partial_minutes"`
	IndeterminateMinutes      int    `json:"indeterminate_minutes"`
	ConflictMinutes           int    `json:"conflict_minutes"`
}

type Totals struct {
	HTTPArrivals              uint64 `json:"http_arrivals"`
	HTTPCompleted             uint64 `json:"http_completed"`
	HTTPRequestBytes          uint64 `json:"http_request_bytes"`
	HTTPResponseBytes         uint64 `json:"http_response_bytes"`
	OpenExchangesUpperBound   uint64 `json:"open_exchanges_upper_bound"`
	OpenConnectionsUpperBound uint64 `json:"open_http_connections_upper_bound"`
	*SensorTotals
}

type SensorTotals struct {
	SensorEvents   uint64            `json:"sensor_events"`
	SensorLogBytes uint64            `json:"sensor_log_bytes"`
	SensorKinds    map[string]uint64 `json:"sensor_kinds"`
}

type Envelope struct {
	Seconds                        int               `json:"seconds"`
	HTTPArrivals                   Rate              `json:"http_arrivals"`
	SensorEvents                   *Rate             `json:"sensor_events"`
	SensorLogBytes                 *Rate             `json:"sensor_log_bytes"`
	HTTPCompleted                  uint64            `json:"http_completed"`
	HTTPRequestBytes               uint64            `json:"http_request_bytes,omitempty"`
	HTTPResponseBytes              uint64            `json:"http_response_bytes,omitempty"`
	PeakHTTPRequestBytesPerMinute  uint64            `json:"peak_http_request_bytes_per_minute,omitempty"`
	PeakHTTPResponseBytesPerMinute uint64            `json:"peak_http_response_bytes_per_minute,omitempty"`
	PeakHTTPBodyBytesPerMinute     uint64            `json:"peak_http_body_bytes_per_minute,omitempty"`
	HTTPProtocols                  map[string]uint64 `json:"http_protocols,omitempty"`
	HTTPMethods                    map[string]uint64 `json:"http_methods,omitempty"`
	HTTPIncompleteRequests         uint64            `json:"http_incomplete_requests,omitempty"`
	HTTPFailedResponses            uint64            `json:"http_failed_responses,omitempty"`
	HTTPStreamingExchanges         uint64            `json:"http_streaming_exchanges,omitempty"`
	HTTPLargeExchanges             uint64            `json:"http_large_exchanges,omitempty"`
	RequestBodyHistogram           [64]uint64        `json:"request_body_histogram"`
	ResponseBodyHistogram          [64]uint64        `json:"response_body_histogram"`
	OpenExchangesUpperBound        uint64            `json:"open_exchanges_upper_bound"`
	OpenConnectionsUpperBound      uint64            `json:"open_http_connections_upper_bound"`
	Targets                        int               `json:"targets"`
	Nodes                          int               `json:"sensor_nodes"`
	SensorSourceBindings           int               `json:"sensor_source_bindings"`
	SensorKinds                    map[string]uint64 `json:"sensor_kinds,omitempty"`
}

type Rate struct {
	Total         uint64  `json:"total"`
	MeanPerSecond float64 `json:"mean_per_second"`
	PeakPerSecond uint64  `json:"peak_per_second"`
	PeakPerMinute uint64  `json:"peak_per_minute"`
	P99PerSecond  uint64  `json:"p99_per_second"`
}

type Calibration struct {
	Version           string              `json:"version"`
	ReferenceProfile  string              `json:"reference_profile"`
	ReviewedCandidate string              `json:"reviewed_candidate"`
	Evidence          string              `json:"evidence"`
	EvidenceSHA256    string              `json:"evidence_sha256"`
	Scope             string              `json:"scope"`
	ReferenceCPUs     int                 `json:"reference_cpus"`
	ReferenceMemory   uint64              `json:"reference_memory_bytes"`
	ReferenceSettings refprofile.Settings `json:"reference_settings"`
}

type StorageEstimate struct {
	CatalogBytes          *uint64 `json:"catalog_bytes"`
	WALBytes              *uint64 `json:"wal_bytes"`
	ArchiveBytes          *uint64 `json:"archive_bytes"`
	ArchiveBytesPerSecond *uint64 `json:"archive_bytes_per_second"`
	Reason                string  `json:"reason"`
}

type RateCheck struct {
	Metric             string `json:"metric"`
	ProjectedPeak      uint64 `json:"projected_peak_per_second"`
	ReferenceSustained uint64 `json:"reference_sustained_per_second"`
	Excess             uint64 `json:"excess_per_second"`
}
