package sizing

import (
	"errors"
	"maps"
	"math"
	"math/bits"
	"slices"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/refprofile"
)

const (
	reviewEvidencePath   = "docs/qualification/capacity-4c8g-r1/independent-review-20261116/review.json"
	reviewEvidenceSHA256 = "456f4e3559dd7c4289b515c7cb94d6bc4d89d3e570d0e4263202a2e2423690ee"
	referenceCandidate   = "1f831ec5fc82ba23bb98d5e1c8da4abcf65bc8dd"
)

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

func referenceCalibration() Calibration {
	return Calibration{Version: "g11-reference-rate-screen.v1", ReferenceProfile: refprofile.Name,
		ReviewedCandidate: referenceCandidate, Evidence: reviewEvidencePath, EvidenceSHA256: reviewEvidenceSHA256,
		Scope:         "independently accepted synthetic ordinary HTTP and mixed sensor runs with sealed custody, local archive and one writer",
		ReferenceCPUs: refprofile.CPUs, ReferenceMemory: refprofile.MemoryBytes, ReferenceSettings: refprofile.Reference()}
}

func (r *representative) classifyHTTP(protocol, method int, b gatewayBucket) {
	if b.Exchanges == 0 {
		return
	}
	if protocol == 2 {
		r.classes["http_upgraded"] = true
	}
	if protocol == 1 {
		r.classes["http2_runtime_cost_unreviewed"] = true
	}
	if b.Streaming != 0 {
		r.classes["http_streaming"] = true
	}
	if b.Large != 0 {
		r.classes["http_large_body"] = true
	}
	if b.IncompleteRequests != 0 || b.FailedResponses != 0 {
		r.classes["http_incomplete_or_failed_exchange"] = true
	}
	if method != 1 {
		r.classes["http_method_class_outside_reference_mix"] = true
	}
	// The accepted exchange used the fixed size in each direction. A
	// matching average alone cannot prove that shape from a histogram.
	referenceBucket := bits.Len64(refprofile.HTTPBodyBytes)
	high, fixedBytes := bits.Mul64(b.Exchanges, refprofile.HTTPBodyBytes)
	if high != 0 || b.RequestBytes != fixedBytes || b.ResponseBytes != fixedBytes ||
		b.RequestHistogram[referenceBucket] != b.Exchanges || b.ResponseHistogram[referenceBucket] != b.Exchanges {
		r.classes["http_body_shape_outside_reference_mix"] = true
	}
}

func (r *representative) classifySensor(kind string) {
	switch kind {
	case contract.SensorProcessExec, contract.SensorProcessExit, contract.SensorSocket, contract.SensorLogFragment:
	default:
		r.classes["sensor_"+kind+"_runtime_cost_unreviewed"] = true
	}
}

func (c *calculator) finish() error {
	report := &c.report
	report.Reasons = []string{"disk_wal_archive_calibration_unavailable", "observer_cost_unavailable",
		"http_body_bytes_measured_at_completion_only"}
	if !c.hasSensor {
		report.Reasons = append(report.Reasons, "sensor_not_deployed_full_stack_fit_unassessed")
	}
	for _, day := range report.Days {
		if slices.ContainsFunc(day.Sources, func(row SourceCoverage) bool { return row.HTTPBodyUnresolvedMinutes != 0 }) {
			report.Reasons = append(report.Reasons, "http_body_coverage_unresolved")
			break
		}
	}
	growth := c.review.GrowthPercent
	if growth == nil {
		report.Reasons = append(report.Reasons, "growth_assumption_missing")
	}
	ref := report.Calibration.ReferenceSettings
	ret := c.review.Retention
	switch {
	case ret.RawSeconds == nil || ret.DerivedSeconds == nil || ret.ArchiveSeconds == nil || ret.IncidentProtectionSeconds == nil:
		report.RetentionAssessment = "unknown_assumptions"
		report.Reasons = append(report.Reasons, "retention_assumptions_incomplete")
	case *ret.RawSeconds == uint64(ref.GroupRetention.RawSeconds) && *ret.DerivedSeconds == uint64(ref.GroupRetention.DerivedSeconds) &&
		*ret.IncidentProtectionSeconds == uint64(ref.IncidentProtectionSeconds):
		report.RetentionAssessment = "reference_local_horizons_match_archive_sizing_unknown"
	default:
		report.RetentionAssessment = "outside_reviewed_local_horizons"
		report.Reasons = append(report.Reasons, "retention_horizons_outside_reference")
	}
	unmeasured := c.review.UnmeasuredPeaks
	if len(c.review.RepresentativeDays) < minimumDays || unmeasured == nil || *unmeasured ||
		report.CompleteRepresentativeDays != len(c.review.RepresentativeDays) {
		report.Verdict = "insufficient_coverage"
		if len(c.review.RepresentativeDays) < minimumDays {
			report.Reasons = append(report.Reasons, "fewer_than_seven_attested_utc_days")
		}
		if report.CompleteRepresentativeDays != len(c.review.RepresentativeDays) {
			report.Reasons = append(report.Reasons, "representative_days_lack_complete_known_timing_coverage")
		}
		if unmeasured == nil {
			report.Reasons = append(report.Reasons, "unmeasured_peaks_assumption_missing")
		} else if *unmeasured {
			report.Reasons = append(report.Reasons, "declared_unmeasured_peaks")
		}
		return nil
	}

	e := &c.rep.envelope
	e.Seconds = c.rep.http.seconds
	if e.Seconds == 0 || c.hasSensor && (c.rep.sensor.seconds != e.Seconds || c.rep.logs.seconds != e.Seconds) {
		return errors.New("no aligned representative rate bins")
	}
	e.HTTPArrivals = c.rep.http.result()
	if c.hasSensor {
		sensorEvents, sensorLogBytes := c.rep.sensor.result(), c.rep.logs.result()
		e.SensorEvents, e.SensorLogBytes = &sensorEvents, &sensorLogBytes
	}
	targets, nodes := map[string]bool{}, map[[2]string]bool{}
	for _, src := range c.plan.Sources {
		if src.Gateway != nil {
			targets[src.Gateway.Target] = true
			continue
		}
		if src.Sensor.NodeUID != "" {
			nodes[[2]string{src.Sensor.Cluster, src.Sensor.NodeUID}] = true
		}
		for _, row := range src.Sensor.Sources {
			targets[row.Target] = true
			e.SensorSourceBindings++
		}
	}
	e.Targets, e.Nodes = len(targets), len(nodes)
	report.Envelope = e
	report.UncalibratedWorkloadClasses = slices.Sorted(maps.Keys(c.rep.classes))
	report.Verdict = "indeterminate"
	report.Reasons = append(report.Reasons, "deployed_workload_cost_and_provisioning_require_review")
	if len(report.UncalibratedWorkloadClasses) != 0 {
		report.Verdict = "unsupported_workload"
		report.Reasons = append(report.Reasons, "workload_classes_lack_reviewed_calibration")
	}
	if growth == nil {
		return nil
	}
	type rateBound struct {
		metric    string
		peak      uint64
		reference uint64
	}
	checks := []rateBound{{"http_arrivals", e.HTTPArrivals.PeakPerSecond, refprofile.HTTPExchangesPerSecond}}
	if c.hasSensor {
		checks = append(checks, rateBound{"sensor_events", e.SensorEvents.PeakPerSecond, refprofile.SensorRecordsPerSecond})
	}
	for _, check := range checks {
		projected, err := growthAdjusted(check.peak, *growth)
		if err != nil {
			return err
		}
		screen := RateCheck{Metric: check.metric, ProjectedPeak: projected, ReferenceSustained: check.reference}
		if projected > check.reference {
			screen.Excess = projected - check.reference
			report.Verdict = "does_not_fit"
			report.Reasons = append(report.Reasons, check.metric+"_exceeds_reference_sustained_rate")
		}
		report.ReferenceRates = append(report.ReferenceRates, screen)
	}
	return nil
}

func growthAdjusted(peak, growth uint64) (uint64, error) {
	hi, lo := bits.Mul64(peak, 100+growth)
	if hi >= 100 {
		return 0, errors.New("projected peak exceeds the integer range")
	}
	rate, remainder := bits.Div64(hi, lo, 100)
	if remainder > 0 {
		if rate == math.MaxUint64 {
			return 0, errors.New("projected peak exceeds the integer range")
		}
		rate++
	}
	return rate, nil
}
