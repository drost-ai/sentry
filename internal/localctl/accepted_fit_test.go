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
