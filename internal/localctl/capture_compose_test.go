package localctl

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/discovery"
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
	active, err := LoadProfile(p.Path())
	if err != nil || active.observing() || active.activation != ActivationActive {
		t.Fatalf("confirmed installation did not reload in active mode: %v", err)
	}
	if err := f.publishPosture(active); err != nil {
		t.Fatal(err)
	}
	cp, err := LoadCheckpoints(active)
	if err != nil || cp.Activation != ActivationActive || cp.Phase != PhasePrepared {
		t.Fatalf("normal lifecycle checkpoint was not updated: %+v %v", cp, err)
	}
	review, err := BuildPlan(active)
	if err != nil || review.Digest != cp.PlanDigest {
		t.Fatalf("normal active plan mismatches its applied checkpoint: %v", err)
	}
	stop, eligibility := composeProjectRun, hostEligibilityFunc
	t.Cleanup(func() { composeProjectRun, hostEligibilityFunc = stop, eligibility })
	stopped := false
	composeProjectRun = func(project, manifest string, _ io.Writer, args ...string) error {
		stopped = project == active.composeProject() && manifest == composeFile(active) && slices.Equal(args, []string{"down"})
		return nil
	}
	if err := StopCustomer(active, false, io.Discard); err != nil || !stopped {
		t.Fatalf("normal stop failed to preserve volumes: %v", err)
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
