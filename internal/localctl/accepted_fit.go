package localctl

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"os"
	"slices"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgprofile"
	sizing "github.com/drost-ai/sentry/internal/platform/sizing/contract"
	"github.com/drost-ai/sentry/internal/refprofile"
	"github.com/drost-ai/sentry/internal/release"
)

const (
	acceptedFitFormat          = "drost.sentry.accepted-sizing-fit.v1"
	acceptedFitSignatureDomain = acceptedFitFormat + "\x00"
	maxCalibratedBodyBucket    = 20 // < 1 MiB (observationLargeBodyBytes)
	maxArchiveHorizonSeconds   = 365 * 86400
)

type signedSizingFit struct {
	Calibration []byte `json:"calibration"`
	Signature   []byte `json:"signature"`
}

type sizingFitCalibration struct {
	Format                           string              `json:"format"`
	Scope                            string              `json:"scope"`
	ReferenceProfile                 string              `json:"reference_profile"`
	HostTuple                        string              `json:"host_tuple"`
	QualificationRelease             string              `json:"qualification_release_sha256"`
	RuntimeImage                     string              `json:"runtime_image_manifest"`
	EdgeImage                        string              `json:"edge_image_manifest"`
	PostgresImage                    string              `json:"postgres_image_manifest"`
	Fit                              sizingFitArm        `json:"fit"`
	Holdout                          sizingFitArm        `json:"holdout"`
	FrozenEnvelopeSHA256             string              `json:"frozen_envelope_sha256"`
	WorkloadSHA256                   string              `json:"workload_sha256"`
	HTTPPerSecond                    uint64              `json:"http_per_second"`
	OpenExchanges                    uint64              `json:"open_exchanges"`
	OpenConnections                  uint64              `json:"open_connections"`
	MinimumDeviceFreeBytes           uint64              `json:"minimum_device_free_bytes"`
	DeviceGroups                     [][]string          `json:"device_groups"`
	Domains                          []sizingFitDomain   `json:"allocation_domains"`
	StorageDevices                   []sizingFitDevice   `json:"storage_devices"`
	BackupSourceScan                 sizingFitBackupMode `json:"backup_source_scan,omitempty"`
	PostgresBackupTempFileLimitBytes uint64              `json:"postgresql_backup_temp_file_limit_bytes,omitempty"`
	TLSChannelBinding                *bool               `json:"tls_channel_binding"`
	TLSMinVersion                    string              `json:"tls_min_version"`
	TLSClientAuth                    string              `json:"tls_client_auth"`
	TLSHTTP2                         *bool               `json:"tls_http2,omitempty"`
	Workload                         *sizingFitWorkload  `json:"workload_envelope,omitempty"`
}

type sizingFitWorkload struct {
	Protocols                  []string `json:"protocols"`
	Methods                    []string `json:"methods"`
	MaxRequestBodyBucket       int      `json:"max_request_body_bucket"`
	MaxResponseBodyBucket      int      `json:"max_response_body_bucket"`
	MaxBodyBytesPerMinute      uint64   `json:"max_body_bytes_per_minute"`
	MaxRequestBytesPerMinute   uint64   `json:"max_request_bytes_per_minute,omitempty"`
	MaxResponseBytesPerMinute  uint64   `json:"max_response_bytes_per_minute,omitempty"`
	AllowIncompleteOrFailed    bool     `json:"allow_incomplete_or_failed,omitempty"`
	AllowChunkedOrStreaming    bool     `json:"allow_chunked_or_streaming,omitempty"`
	MaxBoundaryUnresolvedDelta uint64   `json:"max_boundary_unresolved_delta,omitempty"`
	MaxArchiveRetentionSeconds uint64   `json:"max_archive_retention_seconds,omitempty"`
	ArchiveBytesPerSecond      uint64   `json:"archive_bytes_per_second,omitempty"`
}

type sizingFitArm struct {
	Attempt                        string `json:"attempt"`
	ReceiptSHA256                  string `json:"receipt_sha256"`
	SealSHA256                     string `json:"seal_sha256"`
	Disposition                    string `json:"disposition"`
	WindowSeconds                  uint64 `json:"window_seconds"`
	EnvelopeSHA256                 string `json:"envelope_sha256"`
	PeaksSHA256                    string `json:"gateway_peaks_sha256"`
	BackupSourceEvidenceSHA256     string `json:"backup_source_evidence_sha256,omitempty"`
	ObservedHTTPPerSecond          uint64 `json:"observed_http_per_second"`
	PeakOpenExchanges              uint64 `json:"peak_open_exchanges"`
	PeakOpenConnections            uint64 `json:"peak_open_connections"`
	PeakActiveClientTransports     uint64 `json:"peak_active_client_transports"`
	ObservedPeakBodyBytesPerMinute uint64 `json:"observed_peak_body_bytes_per_minute,omitempty"`
	ObservedMaxRequestBodyBucket   int    `json:"observed_max_request_body_bucket,omitempty"`
	ObservedMaxResponseBodyBucket  int    `json:"observed_max_response_body_bucket,omitempty"`
}

type sizingFitDomain struct {
	Name             string `json:"name"`
	FitPeakBytes     uint64 `json:"fit_peak_bytes"`
	HoldoutPeakBytes uint64 `json:"holdout_peak_bytes"`
	ReserveBytes     uint64 `json:"reserve_bytes"`
}

func verifySignedSizingFit(doc signedSizingFit, installed *release.Verified) (sizingFitCalibration, string, error) {
	var calibration sizingFitCalibration
	pub, err := base64.StdEncoding.DecodeString(installed.Publisher.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize || len(doc.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(pub, append([]byte(acceptedFitSignatureDomain), doc.Calibration...), doc.Signature) {
		return calibration, "", errors.New("sizing fit signature does not match the trusted release publisher")
	}
	calibration, err = decodePlacementDocument[sizingFitCalibration](bytes.NewReader(doc.Calibration))
	if err != nil {
		return calibration, "", err
	}
	class := installed.Manifest.Publisher.Class
	if calibration.Format != acceptedFitFormat ||
		!(calibration.Scope == "customer" && class == release.ClassOfficial ||
			calibration.Scope == "development" && class == release.ClassLocalTest) {
		return calibration, "", errors.New("sizing fit scope does not match the installed release class")
	}
	if !captureDigest(calibration.QualificationRelease) || calibration.QualificationRelease != installed.Digest {
		return calibration, "", errors.New("accepted sizing fit requires the exact qualified release manifest")
	}
	if _, err := calibration.backupTempReserve(); err != nil {
		return calibration, "", err
	}
	fit, holdout := calibration.Fit, calibration.Holdout
	if !contract.ValidName(fit.Attempt) || !contract.ValidName(holdout.Attempt) || fit.Attempt == holdout.Attempt ||
		!captureDigest(fit.ReceiptSHA256) || !captureDigest(holdout.ReceiptSHA256) || fit.ReceiptSHA256 == holdout.ReceiptSHA256 ||
		!captureDigest(fit.SealSHA256) || !captureDigest(holdout.SealSHA256) || fit.SealSHA256 == holdout.SealSHA256 ||
		fit.Disposition != "accepted" || holdout.Disposition != "accepted" ||
		fit.WindowSeconds != 7800 || holdout.WindowSeconds != 7800 ||
		!captureDigest(calibration.FrozenEnvelopeSHA256) || fit.EnvelopeSHA256 != calibration.FrozenEnvelopeSHA256 ||
		holdout.EnvelopeSHA256 != calibration.FrozenEnvelopeSHA256 ||
		!captureDigest(calibration.WorkloadSHA256) || calibration.HostTuple == "" ||
		calibration.ReferenceProfile != refprofile.Name || calibration.TLSChannelBinding == nil || calibration.HTTPPerSecond == 0 ||
		calibration.HTTPPerSecond > refprofile.HTTPExchangesPerSecond ||
		calibration.OpenExchanges == 0 || calibration.OpenConnections == 0 || calibration.MinimumDeviceFreeBytes == 0 {
		return calibration, "", errors.New("sizing fit does not bind independent calibration and holdout evidence and measured limits")
	}
	if calibration.TLSMinVersion != "1.2" && calibration.TLSMinVersion != "1.3" ||
		*calibration.TLSChannelBinding && calibration.TLSMinVersion != "1.3" ||
		!slices.Contains([]string{"none", "request", "require"}, calibration.TLSClientAuth) {
		return calibration, "", errors.New("calibration does not bind the measured TLS capture posture")
	}
	for _, arm := range []sizingFitArm{fit, holdout} {
		if !captureDigest(arm.PeaksSHA256) || arm.ObservedHTTPPerSecond < calibration.HTTPPerSecond ||
			arm.PeakOpenExchanges < calibration.OpenExchanges || arm.PeakOpenConnections < calibration.OpenConnections ||
			arm.PeakActiveClientTransports == 0 || arm.PeakActiveClientTransports > 1101 {
			return calibration, "", errors.New("calibration limits exceed measured gateway peak evidence")
		}
	}
	if fit.PeaksSHA256 == holdout.PeaksSHA256 {
		return calibration, "", errors.New("fit and holdout must have independent gateway peak evidence")
	}
	if err := verifyFitWorkload(calibration); err != nil {
		return calibration, "", err
	}
	return calibration, sha256Hex(doc.Calibration), nil
}

func validUniqueSubset(values []string, allowed []string) bool {
	if len(values) == 0 {
		return false
	}
	seen := make(map[string]bool, len(values))
	for _, v := range values {
		if seen[v] || !slices.Contains(allowed, v) {
			return false
		}
		seen[v] = true
	}
	return true
}

func verifyFitWorkload(calibration sizingFitCalibration) error {
	wantHTTP2 := calibration.TLSHTTP2 != nil && *calibration.TLSHTTP2
	w := calibration.Workload
	if w == nil {
		if wantHTTP2 {
			return errors.New("HTTP/2 sizing fit requires an explicit calibrated workload envelope")
		}
		return nil
	}
	if !validUniqueSubset(w.Protocols, []string{"h1", "h2"}) ||
		!validUniqueSubset(w.Methods, []string{"read", "write", "other"}) {
		return errors.New("sizing workload envelope must declare supported HTTP protocols and method classes")
	}
	if slices.Contains(w.Protocols, "h2") != wantHTTP2 {
		return errors.New("sizing workload envelope HTTP/2 protocols disagree with TLS HTTP/2 posture")
	}
	if w.MaxRequestBodyBucket < 0 || w.MaxRequestBodyBucket > maxCalibratedBodyBucket ||
		w.MaxResponseBodyBucket < 0 || w.MaxResponseBodyBucket > maxCalibratedBodyBucket ||
		w.MaxBodyBytesPerMinute == 0 ||
		w.MaxRequestBytesPerMinute > w.MaxBodyBytesPerMinute ||
		w.MaxResponseBytesPerMinute > w.MaxBodyBytesPerMinute {
		return errors.New("sizing workload envelope has invalid body size buckets or byte-rate bounds")
	}
	maxBoundary := uint64(14) * calibration.OpenExchanges
	if w.MaxBoundaryUnresolvedDelta > maxBoundary {
		return errors.New("sizing workload boundary delta exceeds the open-exchange bound")
	}
	if w.MaxArchiveRetentionSeconds != 0 {
		if w.MaxArchiveRetentionSeconds < 3600 || w.MaxArchiveRetentionSeconds > maxArchiveHorizonSeconds {
			return errors.New("sizing workload archive retention bound is outside supported horizons")
		}
		if w.MaxArchiveRetentionSeconds > 3600 {
			carry, total := bits.Mul64(w.ArchiveBytesPerSecond, w.MaxArchiveRetentionSeconds)
			rateCarry, perMin := bits.Mul64(w.ArchiveBytesPerSecond, 60)
			if w.ArchiveBytesPerSecond == 0 || carry != 0 || total == 0 || rateCarry != 0 || perMin < w.MaxBodyBytesPerMinute {
				return errors.New("multi-hour archive sizing fit requires a non-overflowing archive byte rate covering the body envelope")
			}
		} else if w.ArchiveBytesPerSecond != 0 {
			return errors.New("one-hour archive sizing fit cannot declare an unused archive growth rate")
		}
	} else if w.ArchiveBytesPerSecond != 0 {
		return errors.New("sizing fit archive growth rate requires an explicit archive retention bound")
	}
	for _, arm := range []sizingFitArm{calibration.Fit, calibration.Holdout} {
		if arm.ObservedPeakBodyBytesPerMinute < w.MaxBodyBytesPerMinute ||
			arm.ObservedMaxRequestBodyBucket < w.MaxRequestBodyBucket ||
			arm.ObservedMaxResponseBodyBucket < w.MaxResponseBodyBucket {
			return errors.New("sizing workload envelope exceeds measured fit or holdout body evidence")
		}
	}
	return nil
}

func applyAcceptedSizingFit(ctx context.Context, p *Profile, inputs ObservationReportInputs, result sizing.Report, now time.Time) (sizing.Report, error) {
	installed, err := p.release()
	if err != nil {
		return result, err
	}
	document, err := readPlacementDocument[signedSizingFit](inputs.AcceptedFitPath)
	if err != nil {
		return result, fmt.Errorf("read signed sizing fit: %w", err)
	}
	calibration, digest, err := verifySignedSizingFit(document, installed.Verified)
	if err != nil {
		return result, err
	}
	wantHTTP2 := calibration.TLSHTTP2 != nil && *calibration.TLSHTTP2
	if *calibration.TLSChannelBinding != p.Customer.Gateway.TLSChannelBinding ||
		calibration.TLSMinVersion != p.Customer.TLS.MinVersion || calibration.TLSClientAuth != p.Customer.TLS.ClientAuth ||
		wantHTTP2 != p.Customer.TLS.HTTP2 {
		result.Reasons = append(result.Reasons, "tls_capture_posture_unmeasured")
		return result, nil
	}
	if inputs.ObservingPlan == nil || inputs.CapturePlanPath == "" || inputs.CapturePlacementPath == "" {
		return result, errors.New("accepted sizing fit requires the reviewed observing plan, capture plan and placement receipt")
	}
	target, err := ReadCapturePlan(inputs.CapturePlanPath)
	if err != nil {
		return result, err
	}
	plan, err := validateCapturePlan(p, inputs.ObservingPlan, target)
	if err != nil {
		return result, err
	}
	placement, err := ReadCapturePlacement(inputs.CapturePlacementPath)
	if err != nil {
		return result, err
	}
	candidate, err := evaluateAcceptedSizingFit(result, *plan, placement, calibration, digest, now)
	if errors.Is(err, errUnmeasuredFitBackup) {
		result.Reasons = append(result.Reasons, "backup_source_posture_unmeasured")
		return result, nil
	}
	if errors.Is(err, errUnmeasuredFitStorage) {
		result.Reasons = append(result.Reasons, "storage_backing_or_performance_unmeasured")
		return result, nil
	}
	if err != nil {
		return result, err
	}
	if err := verifyLocalWorkloadEvidence(inputs.WorkloadEvidencePath, candidate.AcceptedFit.LocalWorkloadEvidenceSHA256); err != nil {
		return result, err
	}
	if err := p.verifyObservationProcesses(ctx); err != nil {
		return result, fmt.Errorf("verify observing installation for the accepted sizing fit: %w", err)
	}
	authority, err := readCaptureHostSupport(p, inputs.HostSupportPath)
	if err != nil {
		return result, err
	}
	probe := defaultCaptureProbe()
	probe.hostSupport = authority
	live, err := checkCapturePlacement(ctx, p.composeProject(), *plan, &placement, probe)
	if err != nil {
		return result, fmt.Errorf("recheck installed sizing placement: %w", err)
	}
	if err := measureAcceptedStorage(ctx, *plan, *live, calibration); err != nil {
		if errors.Is(err, errUnmeasuredFitStorage) {
			result.Reasons = append(result.Reasons, "storage_backing_or_performance_unmeasured")
			return result, nil
		}
		return result, fmt.Errorf("verify measured storage performance: %w", err)
	}
	return candidate, nil
}

// The local evidence is hashed on the host. Its contents are never placed
// in the report, passed to the worker, or sent to the release publisher.
func verifyLocalWorkloadEvidence(path, want string) error {
	f, err := os.Open(path)
	if err != nil {
		return errors.New("read locally reviewed workload evidence")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > sizing.DocumentMaxBytes {
		return errors.New("locally reviewed workload evidence must be a bounded regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, sizing.DocumentMaxBytes+1))
	if err != nil || len(raw) > sizing.DocumentMaxBytes || sha256Hex(raw) != want {
		return errors.New("local workload evidence differs from its reviewed digest")
	}
	return nil
}

func evaluateAcceptedSizingFit(report sizing.Report, plan CapturePlan, placement CapturePlacement, fit sizingFitCalibration, digest string, now time.Time) (sizing.Report, error) {
	if err := checkAcceptedWorkload(report, fit, digest, now); err != nil {
		return report, err
	}
	if !captureDigest(fit.QualificationRelease) || fit.QualificationRelease != plan.ReleaseManifestSHA256 {
		return report, errors.New("accepted sizing fit requires the exact qualified capture release manifest")
	}
	if !fit.BackupSourceScan.matches(plan.BackupSourceScan) {
		return report, errUnmeasuredFitBackup
	}
	tempReserve, err := fit.backupTempReserve()
	if err != nil {
		return report, err
	}
	images := make(map[string]string, len(plan.Images))
	for _, image := range plan.Images {
		images[image.Service] = image.ManifestDigest
	}
	if !isImageDigest(fit.RuntimeImage) || !isImageDigest(fit.EdgeImage) || !isImageDigest(fit.PostgresImage) {
		return report, errors.New("accepted sizing fit is missing capture image digests")
	}
	if images["runtime"] != fit.RuntimeImage || images["edge"] != fit.EdgeImage || images["postgres"] != fit.PostgresImage {
		return report, errors.New("accepted sizing fit differs from the exact measured capture images")
	}
	if err := verifyFittedPlacement(plan, placement, fit.HostTuple); err != nil {
		return report, err
	}
	if _, err := checkedFitStorage(fit); err != nil {
		return report, err
	}
	direct, allocation, err := measuredFitAllocation(plan.Targets, fit)
	if err != nil {
		return report, err
	}
	amount := func(role string) *uint64 {
		if bytes := direct[role]; bytes > 0 {
			return &bytes
		}
		return nil
	}
	catalogReserve := direct["postgresql_data"] - tempReserve
	storage := sizing.StorageEstimate{CatalogBytes: &catalogReserve, WALBytes: amount("postgresql_wal"),
		ArchiveBytes: amount("archive"), Reason: "independently_reviewed_fit_and_holdout_allocation_domains"}
	if fit.Workload != nil && report.Review.Retention.ArchiveSeconds != nil && *report.Review.Retention.ArchiveSeconds > 3600 {
		carry, archiveBytes := bits.Mul64(fit.Workload.ArchiveBytesPerSecond, *report.Review.Retention.ArchiveSeconds)
		if carry != 0 || archiveBytes == 0 {
			return report, errors.New("fitted archive horizon overflows storage bounds")
		}
		rate := fit.Workload.ArchiveBytesPerSecond
		storage.ArchiveBytes = &archiveBytes
		storage.ArchiveBytesPerSecond = &rate
		for i := range allocation.Groups {
			if slices.Contains(allocation.Groups[i].Roles, "archive") {
				allocation.Groups[i].ReserveBytes = max(allocation.Groups[i].ReserveBytes, archiveBytes)
			}
		}
		if direct["archive"] > 0 {
			direct["archive"] = max(direct["archive"], archiveBytes)
		}
	}
	provisioning := sizing.ReferenceProvisioning{
		Format: report.ReferenceProvisioning.Format, Status: "accepted_measured_fit", Scope: fit.Scope,
		CalibrationManifest: digest, RoleReserveBytes: direct, PhysicalAllocation: allocation,
		MinimumDeviceFreeBytes: &fit.MinimumDeviceFreeBytes,
	}
	candidate := report
	candidate.ReferenceProvisioning = provisioning
	candidate.Storage = storage
	if storage.ArchiveBytes != nil {
		candidate.RetentionAssessment = "accepted_fit_local_and_archive_horizons"
	}
	if err := verifyFittedCaptureBytes(plan, candidate); err != nil {
		return report, err
	}
	candidate.Verdict = "fits"
	candidate.UncalibratedWorkloadClasses = nil
	candidate.Reasons = []string{"accepted_gateway_only_fit", "sensor_not_deployed_full_stack_fit_unassessed"}
	candidate.Calibration.EvidenceSHA256 = digest
	candidate.AcceptedFit = &sizing.AcceptedFitReport{
		CalibrationSHA256: digest, Scope: fit.Scope, HostTuple: fit.HostTuple,
		QualificationReleaseSHA256: fit.QualificationRelease, FitReceiptSHA256: fit.Fit.ReceiptSHA256,
		HoldoutReceiptSHA256: fit.Holdout.ReceiptSHA256, WorkloadSHA256: fit.WorkloadSHA256,
		LocalWorkloadEvidenceSHA256: report.Review.AcceptedFit.LocalEvidenceSHA256,
		CapturePlanSHA256:           plan.Digest, PlacementSHA256: sha256Hex(renderJSON(placement)),
		BackupSourceScan: plan.BackupSourceScan, PostgresBackupTempReserveBytes: tempReserve,
	}
	return candidate, nil
}

func checkAcceptedWorkload(report sizing.Report, fit sizingFitCalibration, digest string, now time.Time) error {
	scope := report.Review.AcceptedFit
	if scope == nil || scope.CalibrationSHA256 != digest || scope.WorkloadSHA256 != fit.WorkloadSHA256 ||
		!captureDigest(scope.LocalEvidenceSHA256) {
		return errors.New("sizing review does not bind the calibration and locally reviewed workload evidence")
	}
	if fit.Workload != nil {
		return checkAcceptedWebWorkload(report, fit, *fit.Workload, now)
	}
	envelope := report.Envelope
	if report.Verdict != "indeterminate" || envelope == nil ||
		report.CompleteRepresentativeDays < 7 || report.CompleteRepresentativeDays != len(report.Review.RepresentativeDays) ||
		report.Review.GrowthPercent == nil || report.Review.UnmeasuredPeaks == nil || *report.Review.UnmeasuredPeaks ||
		slices.Contains(report.Reasons, "http_body_coverage_unresolved") || len(report.UncalibratedWorkloadClasses) != 0 ||
		report.SensorDeployment != "not_deployed" || envelope.SensorEvents != nil || envelope.SensorLogBytes != nil ||
		envelope.Targets != 1 || envelope.Nodes != 0 || envelope.SensorSourceBindings != 0 ||
		envelope.HTTPArrivals.Total == 0 || envelope.HTTPCompleted != envelope.HTTPArrivals.Total ||
		envelope.OpenExchangesUpperBound > fit.OpenExchanges || envelope.OpenConnectionsUpperBound > fit.OpenConnections ||
		len(report.ReferenceRates) != 1 || report.ReferenceRates[0].Metric != "http_arrivals" ||
		report.ReferenceRates[0].ProjectedPeak < envelope.HTTPArrivals.PeakPerSecond ||
		report.ReferenceRates[0].ProjectedPeak > fit.HTTPPerSecond {
		return errors.New("installed observations are outside the measured gateway-only sizing workload")
	}
	for _, seconds := range []*uint64{report.Review.Retention.RawSeconds, report.Review.Retention.DerivedSeconds,
		report.Review.Retention.ArchiveSeconds, report.Review.Retention.IncidentProtectionSeconds} {
		if seconds == nil || *seconds != 3600 {
			return errors.New("accepted sizing fit requires the measured one-hour retention and protection scope")
		}
	}
	return requireFreshObservations(report, now)
}

func checkAcceptedWebWorkload(report sizing.Report, fit sizingFitCalibration, w sizingFitWorkload, now time.Time) error {
	envelope := report.Envelope
	if (report.Verdict != "indeterminate" && report.Verdict != "unsupported_workload") || envelope == nil ||
		report.CompleteRepresentativeDays < 7 || report.CompleteRepresentativeDays != len(report.Review.RepresentativeDays) ||
		report.Review.GrowthPercent == nil || report.Review.UnmeasuredPeaks == nil || *report.Review.UnmeasuredPeaks ||
		report.SensorDeployment != "not_deployed" || envelope.SensorEvents != nil || envelope.SensorLogBytes != nil ||
		envelope.Targets != 1 || envelope.Nodes != 0 || envelope.SensorSourceBindings != 0 ||
		envelope.HTTPArrivals.Total == 0 || envelope.HTTPCompleted == 0 ||
		envelope.OpenExchangesUpperBound > fit.OpenExchanges || envelope.OpenConnectionsUpperBound > fit.OpenConnections ||
		len(report.ReferenceRates) != 1 || report.ReferenceRates[0].Metric != "http_arrivals" ||
		report.ReferenceRates[0].ProjectedPeak < envelope.HTTPArrivals.PeakPerSecond ||
		report.ReferenceRates[0].ProjectedPeak > fit.HTTPPerSecond {
		return errors.New("installed observations are outside the measured gateway-only sizing workload")
	}
	var delta uint64
	if envelope.HTTPArrivals.Total >= envelope.HTTPCompleted {
		delta = envelope.HTTPArrivals.Total - envelope.HTTPCompleted
	} else {
		delta = envelope.HTTPCompleted - envelope.HTTPArrivals.Total
	}
	dayBoundCarry, dayBound := bits.Mul64(uint64(len(report.Review.RepresentativeDays)), fit.OpenExchanges)
	maxDelta := w.MaxBoundaryUnresolvedDelta
	if dayBoundCarry == 0 && dayBound < maxDelta {
		maxDelta = dayBound
	}
	if delta > maxDelta {
		return errors.New("installed HTTP arrivals and completions differ beyond the calibrated window-boundary bound")
	}
	for _, cls := range report.UncalibratedWorkloadClasses {
		switch cls {
		case "http2_runtime_cost_unreviewed":
			if !slices.Contains(w.Protocols, "h2") {
				return errors.New("installed HTTP/2 traffic is outside the calibrated protocol envelope")
			}
		case "http_method_class_outside_reference_mix":
			if len(envelope.HTTPMethods) == 0 {
				return errors.New("installed HTTP method classes lack representative method counts")
			}
		case "http_body_shape_outside_reference_mix":
		case "http_incomplete_or_failed_exchange":
			if !w.AllowIncompleteOrFailed {
				return errors.New("installed incomplete or failed exchanges are outside the calibrated workload")
			}
		case "http_streaming":
			if !w.AllowChunkedOrStreaming {
				return errors.New("installed streaming or chunked exchanges are outside the calibrated workload")
			}
		default:
			return fmt.Errorf("installed workload class %q is outside the calibrated workload envelope", cls)
		}
	}
	if envelope.HTTPLargeExchanges != 0 {
		return errors.New("installed large HTTP bodies exceed the calibrated capture body bound")
	}
	if !w.AllowIncompleteOrFailed && (envelope.HTTPIncompleteRequests != 0 || envelope.HTTPFailedResponses != 0) {
		return errors.New("installed incomplete or failed exchanges are outside the calibrated workload")
	}
	if !w.AllowChunkedOrStreaming && envelope.HTTPStreamingExchanges != 0 {
		return errors.New("installed streaming or chunked exchanges are outside the calibrated workload")
	}
	for proto, count := range envelope.HTTPProtocols {
		if count > 0 && !slices.Contains(w.Protocols, proto) {
			return fmt.Errorf("installed HTTP protocol %q is outside the calibrated protocol envelope", proto)
		}
	}
	for method, count := range envelope.HTTPMethods {
		if count > 0 && !slices.Contains(w.Methods, method) {
			return fmt.Errorf("installed HTTP method class %q is outside the calibrated method envelope", method)
		}
	}
	for b := w.MaxRequestBodyBucket + 1; b < len(envelope.RequestBodyHistogram); b++ {
		if envelope.RequestBodyHistogram[b] != 0 {
			return errors.New("installed HTTP request body sizes exceed the calibrated request body bound")
		}
	}
	for b := w.MaxResponseBodyBucket + 1; b < len(envelope.ResponseBodyHistogram); b++ {
		if envelope.ResponseBodyHistogram[b] != 0 {
			return errors.New("installed HTTP response body sizes exceed the calibrated response body bound")
		}
	}
	if (envelope.HTTPRequestBytes > 0 || envelope.HTTPResponseBytes > 0) && envelope.PeakHTTPBodyBytesPerMinute == 0 {
		return errors.New("installed sizing report is missing representative peak body byte rates")
	}
	growth := *report.Review.GrowthPercent
	projectedBodyPerMin, err := growthAdjustedFit(envelope.PeakHTTPBodyBytesPerMinute, growth)
	if err != nil || projectedBodyPerMin > w.MaxBodyBytesPerMinute {
		return errors.New("growth-adjusted HTTP body byte rate exceeds the calibrated minute budget")
	}
	if w.MaxRequestBytesPerMinute > 0 {
		projectedReqPerMin, err := growthAdjustedFit(envelope.PeakHTTPRequestBytesPerMinute, growth)
		if err != nil || projectedReqPerMin > w.MaxRequestBytesPerMinute {
			return errors.New("growth-adjusted HTTP request body byte rate exceeds the calibrated minute budget")
		}
	}
	if w.MaxResponseBytesPerMinute > 0 {
		projectedRespPerMin, err := growthAdjustedFit(envelope.PeakHTTPResponseBytesPerMinute, growth)
		if err != nil || projectedRespPerMin > w.MaxResponseBytesPerMinute {
			return errors.New("growth-adjusted HTTP response body byte rate exceeds the calibrated minute budget")
		}
	}
	for _, seconds := range []*uint64{report.Review.Retention.RawSeconds, report.Review.Retention.DerivedSeconds,
		report.Review.Retention.IncidentProtectionSeconds} {
		if seconds == nil || *seconds != 3600 {
			return errors.New("accepted sizing fit requires the measured one-hour local retention and protection scope")
		}
	}
	maxArchive := uint64(3600)
	if w.MaxArchiveRetentionSeconds > 0 {
		maxArchive = w.MaxArchiveRetentionSeconds
	}
	if report.Review.Retention.ArchiveSeconds == nil || *report.Review.Retention.ArchiveSeconds < 3600 ||
		*report.Review.Retention.ArchiveSeconds > maxArchive {
		return errors.New("accepted sizing fit archive retention is outside the calibrated horizon")
	}
	return requireFreshObservations(report, now)
}

func growthAdjustedFit(peak, growth uint64) (uint64, error) {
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

func isImageDigest(digest string) bool {
	return len(digest) > 7 && digest[:7] == "sha256:" && captureDigest(digest[7:])
}

func measuredFitAllocation(targets []captureTarget, fit sizingFitCalibration) (map[string]uint64, *sizing.PhysicalAllocation, error) {
	roles := map[string][]string{
		"engine":  {"docker", "containerd"},
		"catalog": {"postgresql_data"},
		"wal":     {"postgresql_wal"},
		"product": {"postgresql_socket", "spool", "platform_state", "evidence_blobs", "evidence_staging", "frontdoor_state"},
		"archive": {"archive", "archive_staging"},
		"harness": {"backup"},
	}
	for _, target := range targets {
		if target.Role == "preservation_staging" {
			roles["archive"] = append(roles["archive"], target.Role)
		}
	}
	direct := map[string]uint64{}
	allocation := &sizing.PhysicalAllocation{DeviceGroups: fit.DeviceGroups}
	for _, domain := range fit.Domains {
		members := roles[domain.Name]
		if len(members) == 0 || domain.FitPeakBytes == 0 || domain.HoldoutPeakBytes == 0 ||
			domain.ReserveBytes < max(domain.FitPeakBytes, domain.HoldoutPeakBytes) {
			return nil, nil, fmt.Errorf("invalid or unmeasured allocation domain %q", domain.Name)
		}
		delete(roles, domain.Name)
		if len(members) == 1 {
			direct[members[0]] = domain.ReserveBytes
		} else {
			allocation.Groups = append(allocation.Groups, sizing.PhysicalAllocationGroup{Roles: members, ReserveBytes: domain.ReserveBytes})
		}
	}
	if len(roles) != 0 {
		return nil, nil, errors.New("accepted sizing fit is missing a measured allocation domain")
	}
	tempReserve, err := fit.backupTempReserve()
	if err != nil {
		return nil, nil, err
	}
	if tempReserve > math.MaxUint64-direct["postgresql_data"] {
		return nil, nil, errors.New("PostgreSQL data and backup scratch reserves overflow")
	}
	direct["postgresql_data"] += tempReserve
	normalized, err := validateCaptureAllocations(targets, direct, allocation)
	return direct, normalized, err
}

func verifyFittedPlacement(plan CapturePlan, placement CapturePlacement, tuple string) error {
	binding := placement.Binding
	if placement.Format != CapturePlacementFormat || placement.BindingSHA256 != sha256Hex(renderJSON(binding)) ||
		placement.WALDirectoryPresent != (binding.WALDirectory != nil) || placement.VerifiedStagedPostgresID != "" ||
		binding.PlanSHA256 != plan.Digest || binding.ObservingPlanSHA256 != plan.ObservingPlanSHA256 ||
		binding.ReleaseSHA256 != plan.ReleaseManifestSHA256 || binding.HostTuple != tuple ||
		binding.Slice.CPUQuota != 400000 || binding.Slice.CPUPeriod != 100000 ||
		binding.Slice.MemoryMax != refprofile.MemoryBytes || binding.Slice.SwapMax != 0 ||
		len(binding.Targets) != len(plan.Targets) {
		return errors.New("capture placement differs from the accepted sizing host, resource slice or reviewed plans")
	}
	if plan.BackupSourceScan == pgprofile.MaterializedBackupV1 && !validCaptureBackupProject(binding.PostgresBackupProject) {
		return errors.New("materialized backup placement lacks reviewed PostgreSQL quota-domain evidence")
	}
	targets := make(map[string]captureTarget, len(plan.Targets))
	for _, target := range plan.Targets {
		targets[target.Role] = target
	}
	devices := make(map[string]*StorageFilesystem, len(placement.Filesystems))
	for _, fs := range placement.Filesystems {
		if fs.Device == "" || devices[fs.Device] != nil || fs.AvailableBytes > fs.TotalBytes {
			return errors.New("invalid capture placement filesystem")
		}
		devices[fs.Device] = &StorageFilesystem{}
	}
	for _, measured := range binding.Targets {
		target, ok := targets[measured.Role]
		fs := devices[measured.Device]
		if !ok || fs == nil || measured.Volume != target.Volume || measured.Inode == 0 || measured.MountID == 0 {
			return errors.New("capture placement is missing a measured target")
		}
		delete(targets, measured.Role)
		fs.Roles = append(fs.Roles, measured.Role)
		if err := addCaptureReserve(fs, target.RequiredBytes); err != nil {
			return err
		}
	}
	if err := applyCaptureSharedReserves(plan, binding.Targets, devices); err != nil {
		return err
	}
	for _, fs := range placement.Filesystems {
		actual := devices[fs.Device]
		slices.Sort(actual.Roles)
		if len(actual.Roles) == 0 || !slices.Equal(fs.Roles, actual.Roles) || fs.RequiredBytes != actual.RequiredBytes ||
			fs.AvailableBytes < fs.RequiredBytes || fs.AvailableBytes-fs.RequiredBytes < plan.MinimumDeviceFreeBytes {
			return errors.New("capture placement lacks the reviewed reserves and device headroom")
		}
	}
	return nil
}
