package localctl

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	sizing "github.com/drost-ai/sentry/internal/platform/sizing/contract"
	"github.com/drost-ai/sentry/internal/refprofile"
	"github.com/drost-ai/sentry/internal/release"
)

func TestSignedSizingFitBindsTwoAcceptedArmsAndTheReleaseTrustClass(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	installed := &release.Verified{
		Manifest:  &release.Manifest{Publisher: release.Publisher{Class: release.ClassLocalTest}},
		Publisher: release.TrustedPublisher{PublicKey: base64.StdEncoding.EncodeToString(pub)},
	}
	fit, _, _, _ := testSizingFit(t)
	installed.Digest = fit.QualificationRelease
	sign := func(v sizingFitCalibration) signedSizingFit {
		t.Helper()
		p, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return signedSizingFit{Calibration: p, Signature: ed25519.Sign(key, append([]byte(acceptedFitSignatureDomain), p...))}
	}
	doc := sign(fit)
	got, digest, err := verifySignedSizingFit(doc, installed)
	if err != nil || digest != sha256Hex(doc.Calibration) || got.Fit.Attempt != fit.Fit.Attempt {
		t.Fatalf("valid development artifact did not verify: %+v, %v", got, err)
	}
	mutations := []struct {
		name string
		edit func(*sizingFitCalibration)
	}{
		{"customer claim from evaluation key", func(v *sizingFitCalibration) { v.Scope = "customer" }},
		{"reused fit", func(v *sizingFitCalibration) { v.Holdout = v.Fit }},
		{"incomplete holdout", func(v *sizingFitCalibration) { v.Holdout.Disposition = "incomplete" }},
		{"short holdout", func(v *sizingFitCalibration) { v.Holdout.WindowSeconds = 7799 }},
		{"TLS 1.2 fallback with fitted binding", func(v *sizingFitCalibration) { v.TLSChannelBinding = new(true); v.TLSMinVersion = "1.2" }},
		{"peak taken from active permit cap", func(v *sizingFitCalibration) { v.OpenExchanges = 1101 }},
		{"less capacity on holdout", func(v *sizingFitCalibration) { v.Holdout.PeakOpenConnections = 99 }},
		{"different freeze", func(v *sizingFitCalibration) { v.Holdout.EnvelopeSHA256 = strings.Repeat("0", 64) }},
	}
	for _, test := range mutations {
		t.Run(test.name, func(t *testing.T) {
			bad := fit
			test.edit(&bad)
			if _, _, err := verifySignedSizingFit(sign(bad), installed); err == nil {
				t.Fatal("accepted incompatible fit provenance")
			}
		})
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	installed.Publisher.PublicKey = base64.StdEncoding.EncodeToString(otherPub)
	if _, _, err := verifySignedSizingFit(doc, installed); err == nil {
		t.Fatal("accepted a different release publisher key")
	}
	installed.Publisher.PublicKey = base64.StdEncoding.EncodeToString(pub)
	doc.Calibration[len(doc.Calibration)-2] ^= 1
	if _, _, err := verifySignedSizingFit(doc, installed); err == nil {
		t.Fatal("accepted altered signed calibration bytes")
	}
}

func TestAcceptedSizingFitBindsMeasuredDomainsAndCurrentObservation(t *testing.T) {
	fit, plan, placement, now := testSizingFit(t)
	sum := strings.Repeat("1", 64)
	report := testSizingFitReport(fit, sum, now)
	accepted, err := evaluateAcceptedSizingFit(report, plan, placement, fit, sum, now)
	if err != nil || accepted.Verdict != "fits" || accepted.AcceptedFit == nil {
		t.Fatalf("matching development evidence did not fit: %s, %v", accepted.Verdict, err)
	}
	if accepted.AcceptedFit.Scope != "development" || accepted.AcceptedFit.CalibrationSHA256 != sum ||
		len(accepted.ReferenceProvisioning.PhysicalAllocation.Groups) != 3 || accepted.Storage.ArchiveBytes != nil ||
		accepted.ReferenceProvisioning.RoleReserveBytes["docker"] != 0 || accepted.Storage.CatalogBytes == nil {
		t.Fatalf("aggregate reserves were not kept once: %+v", accepted.ReferenceProvisioning)
	}

	oldRuntime := fit
	oldRuntime.RuntimeImage = "sha256:" + strings.Repeat("9", 64)
	if _, err := evaluateAcceptedSizingFit(report, plan, placement, oldRuntime, sum, now); err == nil {
		t.Fatal("capacity qualification crossed a runtime image boundary")
	}
	stale := report
	stale.LatestSnapshotUnix = now.Add(-49 * time.Hour).Unix()
	if _, err := evaluateAcceptedSizingFit(stale, plan, placement, fit, sum, now); err == nil {
		t.Fatal("used stale observations")
	}
	extra := report
	extra.UncalibratedWorkloadClasses = []string{"http_streaming"}
	if _, err := evaluateAcceptedSizingFit(extra, plan, placement, fit, sum, now); err == nil {
		t.Fatal("allowed an unmeasured workload")
	}
	ten := report
	ten.ReferenceRates = []sizing.RateCheck{{Metric: "http_arrivals", ProjectedPeak: 101}}
	if _, err := evaluateAcceptedSizingFit(ten, plan, placement, fit, sum, now); err == nil {
		t.Fatal("allowed forecast growth outside the measured rate")
	}
	shallow := placement
	shallow.Filesystems = slices.Clone(placement.Filesystems)
	shallow.Filesystems[0].AvailableBytes = shallow.Filesystems[0].RequiredBytes
	if _, err := evaluateAcceptedSizingFit(report, plan, shallow, fit, sum, now); err == nil {
		t.Fatal("allowed inadequate physical headroom")
	}
	missing := fit
	missing.Domains = missing.Domains[:len(missing.Domains)-1]
	if _, err := evaluateAcceptedSizingFit(report, plan, placement, missing, sum, now); err == nil {
		t.Fatal("allowed a partial physical role budget")
	}
	under := fit
	under.Domains = slices.Clone(fit.Domains)
	under.Domains[0].FitPeakBytes = under.Domains[0].ReserveBytes + 1
	if _, err := evaluateAcceptedSizingFit(report, plan, placement, under, sum, now); err == nil {
		t.Fatal("allowed reserve below the measured domain")
	}
}

func TestAcceptedSizingWorkloadEvidenceUsesLocalFileDigest(t *testing.T) {
	contents := []byte("reviewed synthetic workload")
	path := filepath.Join(t.TempDir(), "review")
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyLocalWorkloadEvidence(path, sha256Hex(contents)); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"", filepath.Dir(path)} {
		if err := verifyLocalWorkloadEvidence(invalid, sha256Hex(contents)); err == nil {
			t.Fatal("accepted non-file workload evidence")
		}
	}
	if err := verifyLocalWorkloadEvidence(path, sha256Hex([]byte("different"))); err == nil {
		t.Fatal("accepted a different workload file")
	}
}

func testSizingFit(t *testing.T) (sizingFitCalibration, CapturePlan, CapturePlacement, time.Time) {
	t.Helper()
	pin := func(a string) string { return strings.Repeat(a, 64) }
	roles := []string{"docker", "containerd", "postgresql_data", "postgresql_wal", "postgresql_socket",
		"spool", "platform_state", "evidence_blobs", "evidence_staging", "frontdoor_state", "archive", "archive_staging", "backup"}
	fit := sizingFitCalibration{
		Format: acceptedFitFormat, Scope: "development", ReferenceProfile: refprofile.Name, HostTuple: "qualified-host", TLSChannelBinding: new(false), TLSMinVersion: "1.3", TLSClientAuth: "none",
		QualificationRelease: pin("a"), RuntimeImage: "sha256:" + pin("b"), EdgeImage: "sha256:" + pin("c"),
		PostgresImage: "sha256:" + pin("d"), FrozenEnvelopeSHA256: pin("e"), WorkloadSHA256: pin("f"),
		Fit: sizingFitArm{Attempt: "fit-fixture", ReceiptSHA256: pin("1"), SealSHA256: pin("2"),
			Disposition: "accepted", WindowSeconds: 7800, EnvelopeSHA256: pin("e"),
			PeaksSHA256: pin("c"), ObservedHTTPPerSecond: 100, PeakOpenExchanges: 100, PeakOpenConnections: 100, PeakActiveClientTransports: 300},
		Holdout: sizingFitArm{Attempt: "holdout-fixture", ReceiptSHA256: pin("3"), SealSHA256: pin("4"),
			Disposition: "accepted", WindowSeconds: 7800, EnvelopeSHA256: pin("e"),
			PeaksSHA256: pin("d"), ObservedHTTPPerSecond: 100, PeakOpenExchanges: 100, PeakOpenConnections: 100, PeakActiveClientTransports: 300},
		HTTPPerSecond: 100, OpenExchanges: 100, OpenConnections: 100, MinimumDeviceFreeBytes: 1000,
		DeviceGroups: [][]string{roles},
		StorageDevices: []sizingFitDevice{{
			Roles: roles, FitSampleSHA256: pin("1"), HoldoutSampleSHA256: pin("2"),
			Fit:     fitStorageSample{Protocol: fitStorageProtocol, BackingSHA256: pin("d"), SyncedBytesPerSec: 1024, SmallSyncP95NS: 300},
			Holdout: fitStorageSample{Protocol: fitStorageProtocol, BackingSHA256: pin("d"), SyncedBytesPerSec: 1024, SmallSyncP95NS: 310},
		}},
	}
	for _, domain := range []string{"engine", "catalog", "wal", "product", "archive", "harness"} {
		fit.Domains = append(fit.Domains, sizingFitDomain{Name: domain, FitPeakBytes: 20, HoldoutPeakBytes: 21, ReserveBytes: 25})
	}
	plan := CapturePlan{Digest: pin("8"), ObservingPlanSHA256: pin("9"), ReleaseManifestSHA256: pin("a"),
		Images: []captureImage{{Service: "runtime", ManifestDigest: fit.RuntimeImage}, {Service: "edge", ManifestDigest: fit.EdgeImage},
			{Service: "postgres", ManifestDigest: fit.PostgresImage}},
		MinimumDeviceFreeBytes: fit.MinimumDeviceFreeBytes,
	}
	binding := capturePlacementBinding{PlanSHA256: plan.Digest, ObservingPlanSHA256: plan.ObservingPlanSHA256,
		ReleaseSHA256: plan.ReleaseManifestSHA256, HostTuple: fit.HostTuple,
		Slice: captureSlice{CPUQuota: 400000, CPUPeriod: 100000, MemoryMax: refprofile.MemoryBytes},
	}
	for i, role := range roles {
		plan.Targets = append(plan.Targets, captureTarget{Role: role})
		binding.Targets = append(binding.Targets, captureMeasuredTarget{Role: role, Device: "8:1", MountID: 7, Inode: uint64(i + 1)})
	}
	direct, allocation, err := measuredFitAllocation(plan.Targets, fit)
	if err != nil {
		t.Fatal(err)
	}
	plan.PhysicalAllocation = allocation
	for i := range plan.Targets {
		plan.Targets[i].RequiredBytes = direct[plan.Targets[i].Role]
	}
	sorted := slices.Clone(roles)
	slices.Sort(sorted)
	placement := CapturePlacement{Format: CapturePlacementFormat, Binding: binding, BindingSHA256: sha256Hex(renderJSON(binding)),
		Filesystems: []StorageFilesystem{{Device: "8:1", Roles: sorted, AvailableBytes: 2000, RequiredBytes: 150, TotalBytes: 3000}}}
	return fit, plan, placement, time.Date(2026, 11, 20, 21, 0, 0, 0, time.UTC)
}

func testSizingFitReport(fit sizingFitCalibration, sum string, now time.Time) sizing.Report {
	var days []sizing.DayCoverage
	var reviewed []string
	for i := 7; i >= 1; i-- {
		day := now.AddDate(0, 0, -i).Format(time.DateOnly)
		days = append(days, sizing.DayCoverage{Date: day, Representative: true, Complete: true})
		reviewed = append(reviewed, day)
	}
	seconds := uint64(3600)
	return sizing.Report{Verdict: "indeterminate", GeneratedAt: now, LatestSnapshotUnix: now.Add(-time.Minute).Unix(),
		Days: days, CompleteRepresentativeDays: 7, SensorDeployment: "not_deployed",
		Review: sizing.Review{RepresentativeDays: reviewed, GrowthPercent: new(uint64(0)), UnmeasuredPeaks: new(false),
			AcceptedFit: &sizing.AcceptedFitWorkloadReview{CalibrationSHA256: sum, WorkloadSHA256: fit.WorkloadSHA256, LocalEvidenceSHA256: strings.Repeat("5", 64)},
			Retention:   sizing.Retention{RawSeconds: &seconds, DerivedSeconds: &seconds, ArchiveSeconds: &seconds, IncidentProtectionSeconds: &seconds}},
		Envelope: &sizing.Envelope{Targets: 1, HTTPArrivals: sizing.Rate{Total: 700, PeakPerSecond: 90},
			HTTPCompleted: 700, OpenExchangesUpperBound: 35, OpenConnectionsUpperBound: 48},
		ReferenceRates: []sizing.RateCheck{{Metric: "http_arrivals", ProjectedPeak: 90}},
	}
}

func testWebBrowsingFit(t *testing.T) (sizingFitCalibration, CapturePlan, CapturePlacement, sizing.Report, string, time.Time) {
	t.Helper()
	fit, plan, placement, now := testSizingFit(t)
	sum := strings.Repeat("2", 64)
	fit.TLSHTTP2 = new(true)
	fit.Workload = &sizingFitWorkload{
		Protocols:                  []string{"h1", "h2"},
		Methods:                    []string{"read", "write"},
		MaxRequestBodyBucket:       14,              // < 16 KiB
		MaxResponseBodyBucket:      18,              // < 256 KiB (covers 37,898 B HTML + 85,885 B CSS)
		MaxBodyBytesPerMinute:      120 * (1 << 20), // 120 MiB/min
		MaxRequestBytesPerMinute:   20 * (1 << 20),
		MaxResponseBytesPerMinute:  110 * (1 << 20),
		AllowIncompleteOrFailed:    true,
		AllowChunkedOrStreaming:    true,
		MaxBoundaryUnresolvedDelta: 10,
		MaxArchiveRetentionSeconds: 7 * 86400,
		ArchiveBytesPerSecond:      3 * (1 << 20), // 180 MiB/min >= 120 MiB/min
	}
	fit.Fit.ObservedPeakBodyBytesPerMinute = 128 * (1 << 20)
	fit.Fit.ObservedMaxRequestBodyBucket = 14
	fit.Fit.ObservedMaxResponseBodyBucket = 18
	fit.Holdout.ObservedPeakBodyBytesPerMinute = 125 * (1 << 20)
	fit.Holdout.ObservedMaxRequestBodyBucket = 14
	fit.Holdout.ObservedMaxResponseBodyBucket = 18

	report := testSizingFitReport(fit, sum, now)
	// Real website observation output from BuildReport: static screen says unsupported_workload,
	// includes minute-boundary crossings ("http_body_coverage_unresolved"), HTTP/2 GETs + POSTs,
	// variable body sizes (37,898 B bucket 16, 85,885 B bucket 17), 20% planned growth, and 7-day archive retention.
	report.Verdict = "unsupported_workload"
	report.Reasons = []string{"deployment_storage_cost_unresolved", "observer_cost_unavailable",
		"http_body_bytes_measured_at_completion_only", "http_body_coverage_unresolved", "workload_classes_lack_reviewed_calibration"}
	report.UncalibratedWorkloadClasses = []string{
		"http2_runtime_cost_unreviewed",
		"http_body_shape_outside_reference_mix",
		"http_incomplete_or_failed_exchange",
		"http_method_class_outside_reference_mix",
		"http_streaming",
	}
	report.Review.GrowthPercent = new(uint64(20))
	archiveWeek := uint64(7 * 86400)
	report.Review.Retention.ArchiveSeconds = &archiveWeek
	report.ReferenceRates = []sizing.RateCheck{{Metric: "http_arrivals", ProjectedPeak: 36, ReferenceSustained: 100}}

	e := report.Envelope
	e.HTTPArrivals = sizing.Rate{Total: 88427, PeakPerSecond: 30}
	e.HTTPCompleted = 88425 // 2 in-flight exchanges across day boundaries
	e.HTTPRequestBytes = 4 * (1 << 20)
	e.HTTPResponseBytes = 3940 * (1 << 20)
	e.PeakHTTPRequestBytesPerMinute = 2 * (1 << 20)
	e.PeakHTTPResponseBytesPerMinute = 48 * (1 << 20)
	e.PeakHTTPBodyBytesPerMinute = 50 * (1 << 20) // * 1.20 = 60 MiB/min <= 120 MiB/min
	e.HTTPProtocols = map[string]uint64{"h1": 8425, "h2": 80000}
	e.HTTPMethods = map[string]uint64{"read": 87925, "write": 500}
	e.HTTPIncompleteRequests = 3
	e.HTTPFailedResponses = 7
	e.HTTPStreamingExchanges = 120
	e.RequestBodyHistogram[0] = 87925
	e.RequestBodyHistogram[11] = 500
	e.ResponseBodyHistogram[10] = 500
	e.ResponseBodyHistogram[16] = 61355 // 37,898 B homepage GET
	e.ResponseBodyHistogram[17] = 26570 // 85,885 B CSS GET

	// Provision archive group for the 7-day archive retention (3 MiB/s * 604800 s).
	wantArchive := fit.Workload.ArchiveBytesPerSecond * archiveWeek
	for i := range plan.PhysicalAllocation.Groups {
		if slices.Contains(plan.PhysicalAllocation.Groups[i].Roles, "archive") {
			plan.PhysicalAllocation.Groups[i].ReserveBytes = wantArchive
		}
	}
	placement.Filesystems[0].RequiredBytes = 125 + wantArchive
	placement.Filesystems[0].AvailableBytes = placement.Filesystems[0].RequiredBytes + plan.MinimumDeviceFreeBytes + 4096
	placement.Filesystems[0].TotalBytes = placement.Filesystems[0].AvailableBytes + 4096
	return fit, plan, placement, report, sum, now
}

func TestAcceptedWebBrowsingSizingFitQualifiesOrdinaryWebsiteAndScalesArchiveReserve(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fit, plan, placement, report, sum, now := testWebBrowsingFit(t)
	installed := &release.Verified{
		Digest:    fit.QualificationRelease,
		Manifest:  &release.Manifest{Publisher: release.Publisher{Class: release.ClassLocalTest}},
		Publisher: release.TrustedPublisher{PublicKey: base64.StdEncoding.EncodeToString(pub)},
	}
	sign := func(v sizingFitCalibration) signedSizingFit {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return signedSizingFit{Calibration: raw, Signature: ed25519.Sign(key, append([]byte(acceptedFitSignatureDomain), raw...))}
	}
	if _, _, err := verifySignedSizingFit(sign(fit), installed); err != nil {
		t.Fatalf("valid web browsing fit rejected: %v", err)
	}
	accepted, err := evaluateAcceptedSizingFit(report, plan, placement, fit, sum, now)
	if err != nil || accepted.Verdict != "fits" || accepted.AcceptedFit == nil || len(accepted.UncalibratedWorkloadClasses) != 0 {
		t.Fatalf("ordinary web browsing workload did not qualify: verdict=%s classes=%v err=%v",
			accepted.Verdict, accepted.UncalibratedWorkloadClasses, err)
	}
	wantArchive := fit.Workload.ArchiveBytesPerSecond * (*report.Review.Retention.ArchiveSeconds)
	if accepted.Storage.ArchiveBytes == nil || *accepted.Storage.ArchiveBytes != wantArchive ||
		accepted.RetentionAssessment != "accepted_fit_local_and_archive_horizons" {
		t.Fatalf("multi-day archive reserve was not bound in report storage: %+v (%s)", accepted.Storage, accepted.RetentionAssessment)
	}

	// Verify signed-fit structural invariants fail closed.
	for _, tc := range []struct {
		name string
		edit func(*sizingFitCalibration)
	}{
		{"h2 without workload envelope", func(v *sizingFitCalibration) { v.Workload = nil }},
		{"h2 posture disagrees with protocols", func(v *sizingFitCalibration) { v.TLSHTTP2 = new(false) }},
		{"upgraded protocol forbidden", func(v *sizingFitCalibration) { v.Workload.Protocols = []string{"h1", "h2", "upgrade"} }},
		{"body bucket over 1 MiB cap", func(v *sizingFitCalibration) { v.Workload.MaxResponseBodyBucket = 21 }},
		{"holdout body rate below claimed envelope", func(v *sizingFitCalibration) {
			v.Holdout.ObservedPeakBodyBytesPerMinute = v.Workload.MaxBodyBytesPerMinute - 1
		}},
		{"fit response bucket below claimed envelope", func(v *sizingFitCalibration) {
			v.Fit.ObservedMaxResponseBodyBucket = v.Workload.MaxResponseBodyBucket - 1
		}},
		{"archive rate below peak body rate", func(v *sizingFitCalibration) {
			v.Workload.ArchiveBytesPerSecond = 1 * (1 << 20) // 60 MiB/min < 120 MiB/min
		}},
	} {
		t.Run("calibration/"+tc.name, func(t *testing.T) {
			bad := fit
			if fit.Workload != nil {
				w := *fit.Workload
				w.Protocols = slices.Clone(fit.Workload.Protocols)
				w.Methods = slices.Clone(fit.Workload.Methods)
				bad.Workload = &w
			}
			tc.edit(&bad)
			if _, _, err := verifySignedSizingFit(sign(bad), installed); err == nil {
				t.Fatal("accepted invalid web workload calibration")
			}
		})
	}

	// Verify workload and physical-reserve negative controls fail closed.
	cloneReport := func() sizing.Report {
		r := report
		e := *report.Envelope
		e.HTTPProtocols = map[string]uint64{"h1": 8425, "h2": 80000}
		e.HTTPMethods = map[string]uint64{"read": 87925, "write": 500}
		r.Envelope = &e
		r.UncalibratedWorkloadClasses = slices.Clone(report.UncalibratedWorkloadClasses)
		return r
	}
	for _, tc := range []struct {
		name string
		edit func(*sizing.Report, *CapturePlan)
	}{
		{"uncalibrated upgraded traffic", func(r *sizing.Report, _ *CapturePlan) {
			r.UncalibratedWorkloadClasses = append(r.UncalibratedWorkloadClasses, "http_upgraded")
		}},
		{"large body over 1 MiB", func(r *sizing.Report, _ *CapturePlan) {
			r.Envelope.HTTPLargeExchanges = 1
		}},
		{"response body bucket exceeds fit", func(r *sizing.Report, _ *CapturePlan) {
			r.Envelope.ResponseBodyHistogram[19] = 1
		}},
		{"uncalibrated HTTP method class", func(r *sizing.Report, _ *CapturePlan) {
			r.Envelope.HTTPMethods["other"] = 1
		}},
		{"growth-adjusted body byte rate exceeds fit", func(r *sizing.Report, _ *CapturePlan) {
			r.Envelope.PeakHTTPBodyBytesPerMinute = 101 * (1 << 20) // * 1.20 > 120 MiB/min
		}},
		{"boundary arrival delta exceeds cap", func(r *sizing.Report, _ *CapturePlan) {
			r.Envelope.HTTPCompleted = r.Envelope.HTTPArrivals.Total - 11
		}},
		{"under-provisioned multi-day archive group", func(_ *sizing.Report, p *CapturePlan) {
			for i := range p.PhysicalAllocation.Groups {
				if slices.Contains(p.PhysicalAllocation.Groups[i].Roles, "archive") {
					p.PhysicalAllocation.Groups[i].ReserveBytes = wantArchive - 1
				}
			}
		}},
	} {
		t.Run("workload/"+tc.name, func(t *testing.T) {
			badReport := cloneReport()
			badPlan := plan
			groups := slices.Clone(plan.PhysicalAllocation.Groups)
			badPlan.PhysicalAllocation = &sizing.PhysicalAllocation{
				DeviceGroups: plan.PhysicalAllocation.DeviceGroups,
				Groups:       groups,
			}
			tc.edit(&badReport, &badPlan)
			if _, err := evaluateAcceptedSizingFit(badReport, badPlan, placement, fit, sum, now); err == nil {
				t.Fatal("accepted out-of-envelope web workload or archive plan")
			}
		})
	}
}
