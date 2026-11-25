package localctl

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/discovery"
	"github.com/drost-ai/sentry/internal/platform/sizing"
)

func TestConfirmedCaptureUsesNormalCustomerLifecycle(t *testing.T) {
	p, before, opts := preparedCaptureFixture(t)
	plan, err := BuildCapturePlan(p, before, opts)
	if err != nil {
		t.Fatal(err)
	}
	c := fixtureCaptureReview()
	c.Installation = p.Installation
	c.ProfileSHA256, c.ObservationStart, c.ObservationStore = p.Digest(), p.observationStart, p.observationStore
	c.Binding.PlanSHA256, c.Binding.ObservingPlanSHA256, c.Binding.ReleaseSHA256 = plan.Digest, plan.ObservingPlanSHA256, plan.ReleaseManifestSHA256
	c.BindingSHA256 = sha256Hex(renderJSON(c.Binding))
	placement := CapturePlacement{Format: CapturePlacementFormat, Binding: c.Binding, BindingSHA256: c.BindingSHA256}
	f, err := newCaptureComposeEffects(p, c, captureReviewFiles{Plan: *plan, Placement: placement}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	l := p.Layout()
	collector := filepath.Join(p.sizingStore(), "preserved")
	if err := os.WriteFile(collector, []byte("observing totals"), 0600); err != nil {
		t.Fatal(err)
	}
	// The observation and active route files must differ, and preparing
	// the candidate must not replace the observing gateway configuration.
	if bytes.Equal(f.activeFiles[f.configPaths()["gateway"]], f.observerFiles[f.configPaths()["gateway"]]) ||
		!captureFilesMatch(f.observerFiles) {
		t.Fatal("rendering capture staging changed the observing route")
	}
	if err := captureWriteFiles(f.activeFiles); err != nil {
		t.Fatal(err)
	}
	c.Phase = captureConfirmed
	if err := saveCaptureTransition(l, c); err != nil {
		t.Fatal(err)
	}
	// Kill boundary: both ordinary metadata files still record observing.
	pending, err := LoadProfile(p.Path())
	if err != nil || !pending.observing() {
		t.Fatalf("confirmed installation published active mode before repairing ordinary metadata: %v", err)
	}
	if err := pending.refuseUnresolvedCaptureCheckpoint(); err == nil {
		t.Fatal("ordinary prepare can bypass confirmed publication recovery")
	}
	proven := &captureRetryFixture{state: captureObservedState{StagedReady: true, CaptureRoute: true, CaptureReceiptVerified: true}}
	if err := finishCapturePublication(t.Context(), p, c, proven, func() error { return f.publishPosture(f.active) }); err != nil {
		t.Fatal(err)
	}
	active, err := LoadProfile(p.Path())
	if err != nil || active.activation != ActivationActive {
		t.Fatalf("published installation did not reload in active mode: %v", err)
	}
	cp, err := LoadCheckpoints(active)
	if err != nil || cp.Activation != ActivationActive || cp.Phase != PhasePrepared {
		t.Fatalf("normal lifecycle checkpoint was not updated: %+v %v", cp, err)
	}
	review, err := BuildPlan(active)
	if err != nil || review.Digest != cp.PlanDigest {
		t.Fatalf("normal active plan mismatches its applied checkpoint: %v", err)
	}
	stop, eligibility, docker := composeProjectRun, hostEligibilityFunc, upgradeDocker
	t.Cleanup(func() { composeProjectRun, hostEligibilityFunc, upgradeDocker = stop, eligibility, docker })
	// The fixture prepares an owned manifest but never creates a PostgreSQL
	// container. Exercise the scoped empty lookup before Compose down.
	lookups := 0
	upgradeDocker = func(args ...string) ([]byte, error) {
		want := []string{"ps", "-a", "--no-trunc", "--filter", "label=com.docker.compose.project=" + active.composeProject(),
			"--filter", "label=com.docker.compose.service=postgres", "--format", "{{.ID}}"}
		if !slices.Equal(args, want) {
			t.Fatalf("unexpected Docker lookup before normal stop: %q", args)
		}
		lookups++
		return nil, nil
	}
	stopped := false
	composeProjectRun = func(project, manifest string, _ io.Writer, args ...string) error {
		stopped = lookups == 1 && project == active.composeProject() && manifest == composeFile(active) &&
			slices.Equal(args, []string{"down"})
		return nil
	}
	if err := StopCustomer(active, false, io.Discard); err != nil || !stopped {
		t.Fatalf("normal stop failed to preserve volumes: %v", err)
	}
	// A completed installation can remain stopped and reuse the ordinary
	// lifecycle. Its retired probe receipt is irrelevant to publication.
	if err := finishCapturePublication(t.Context(), active, c, nil, nil); err != nil {
		t.Fatalf("already published stopped installation unexpectedly required live capture: %v", err)
	}
	hostChecked := false
	hostEligibilityFunc = func(context.Context) (*discovery.Eligibility, error) {
		hostChecked = true
		return &discovery.Eligibility{Status: discovery.StatusIneligible, Reasons: []string{"fixture host"}}, nil
	}
	if err := Prepare(active, review, io.Discard); err == nil || !hostChecked || !strings.Contains(err.Error(), "fixture host") {
		t.Fatalf("normal prepare did not reach its host preflight: %v", err)
	}
	status, err := CustomerStatus(active)
	if err != nil || status.Install.Activation != ActivationActive || status.Install.CaptureTransitionPhase != string(captureConfirmed) {
		t.Fatalf("confirmed capture status after stop: %+v, %v", status, err)
	}
	if data, err := os.ReadFile(collector); err != nil || string(data) != "observing totals" {
		t.Fatal("capture finalization or normal stop lost the observing store")
	}
}

func TestConfirmedCaptureRepairsPartialMetadataOnlyAfterLiveVerification(t *testing.T) {
	for _, tc := range []struct {
		name, phase string
		state       captureObservedState
	}{
		{"missing receipt", "receipt", captureObservedState{CaptureRoute: true, StagedReady: true}},
		{"wrong route", "route", captureObservedState{ObservingRoute: true, StagedReady: true, CaptureReceiptVerified: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, _ := preparedCaptureFixture(t)
			c := fixtureCaptureReview()
			c.Installation, c.ProfileSHA256 = p.Installation, p.Digest()
			c.Phase = captureConfirmed
			if err := saveCaptureTransition(p.Layout(), c); err != nil {
				t.Fatal(err)
			}
			owned, err := LoadOwned(p)
			if err != nil {
				t.Fatal(err)
			}
			// Crash after the first stock metadata write. The second still
			// says observing and cannot be advanced from the checkpoint alone.
			owned.Activation, owned.ObservationStart, owned.ObservationStore = ActivationActive, 0, ""
			if err := saveOwned(p, owned); err != nil {
				t.Fatal(err)
			}
			f := &captureRetryFixture{state: tc.state}
			called := false
			err = finishCapturePublication(t.Context(), p, c, f, func() error {
				called = true
				return nil
			})
			if called || !errors.Is(err, errCaptureRolledBack) || !f.state.CaptureEvidenceRetained {
				t.Fatalf("unsafe partial metadata publication for %s: publication=%t, error=%v", tc.phase, called, err)
			}
			cp, loadErr := LoadCheckpoints(p)
			if loadErr != nil || cp.Activation != ActivationObserving {
				t.Fatalf("wrong route changed the ordinary activation checkpoint: %+v %v", cp, loadErr)
			}
		})
	}
}

func TestCaptureFitRequiresEveryPhysicalRoleAndPerDeviceHeadroom(t *testing.T) {
	p, observing, opts := preparedCaptureFixture(t)
	plan, err := BuildCapturePlan(p, observing, opts)
	if err != nil {
		t.Fatal(err)
	}
	fitted := uint64(9)
	report := sizing.Report{Storage: sizing.StorageEstimate{CatalogBytes: &fitted, WALBytes: &fitted, ArchiveBytes: &fitted}}
	report.ReferenceProvisioning.RoleReserveBytes = map[string]uint64{}
	for _, role := range plan.Targets {
		report.ReferenceProvisioning.RoleReserveBytes[role.Role] = 9
	}
	var sameDevice []string
	for _, target := range plan.Targets {
		sameDevice = append(sameDevice, target.Role)
	}
	plan.PhysicalAllocation = &sizing.PhysicalAllocation{DeviceGroups: [][]string{sameDevice}}
	report.ReferenceProvisioning.PhysicalAllocation = plan.PhysicalAllocation
	if err := verifyFittedCaptureBytes(*plan, report); err != nil {
		t.Fatalf("complete fitted disk plan refused: %v", err)
	}
	for _, role := range []string{"docker", "containerd", "spool", "archive_staging", "evidence_staging", "platform_state"} {
		report.ReferenceProvisioning.RoleReserveBytes[role] = 11
		if err := verifyFittedCaptureBytes(*plan, report); err == nil || !strings.Contains(err.Error(), role) {
			t.Fatalf("another reserve's slack covered an invalid allocation for %s: %v", role, err)
		}
		report.ReferenceProvisioning.RoleReserveBytes[role] = 9
	}
	delete(report.ReferenceProvisioning.RoleReserveBytes, "spool")
	if err := verifyFittedCaptureBytes(*plan, report); err == nil {
		t.Fatal("an absent fitted spool role passed")
	}
	report.ReferenceProvisioning.RoleReserveBytes["spool"] = 9
	plan.MinimumDeviceFreeBytes = 1
	report.ReferenceProvisioning.MinimumDeviceFreeBytes = &fitted
	if err := verifyFittedCaptureBytes(*plan, report); err == nil {
		t.Fatal("one-byte headroom passed a calibrated customer floor")
	}
	plan.MinimumDeviceFreeBytes = fitted
	if err := verifyFittedCaptureBytes(*plan, report); err != nil {
		t.Fatalf("headroom at the calibrated customer floor refused: %v", err)
	}
}

func TestCaptureStagePostgresCreateArgsAreValidForComposeV2(t *testing.T) {
	p, before, opts := preparedCaptureFixture(t)
	plan, err := BuildCapturePlan(p, before, opts)
	if err != nil {
		t.Fatal(err)
	}
	c := fixtureCaptureReview()
	c.Installation = p.Installation
	c.ProfileSHA256, c.ObservationStart, c.ObservationStore = p.Digest(), p.observationStart, p.observationStore
	c.Binding.PlanSHA256, c.Binding.ObservingPlanSHA256, c.Binding.ReleaseSHA256 = plan.Digest, plan.ObservingPlanSHA256, plan.ReleaseManifestSHA256
	c.BindingSHA256 = sha256Hex(renderJSON(c.Binding))
	placement := CapturePlacement{Format: CapturePlacementFormat, Binding: c.Binding, BindingSHA256: c.BindingSHA256}
	f, err := newCaptureComposeEffects(p, c, captureReviewFiles{Plan: *plan, Placement: placement}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	// docker compose create does not accept --no-deps; postgres must have no
	// depends_on so creating it cannot touch other services.
	pg, ok := f.runtime.Services["postgres"]
	if !ok {
		t.Fatal("rendered capture runtime manifest is missing postgres service")
	}
	if len(pg.DependsOn) != 0 {
		t.Fatalf("postgres service unexpectedly declares depends_on %v", pg.DependsOn)
	}
	args := capturePostgresCreateArgs()
	if !slices.Equal(args, []string{"create", "--no-recreate", "postgres"}) {
		t.Fatalf("unexpected capture postgres create args: %q", args)
	}
	if slices.Contains(args, "--no-deps") {
		t.Fatal("docker compose create does not support --no-deps")
	}
}
