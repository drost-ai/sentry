package localctl

import (
	"context"
	"errors"

	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaptureCheckpointDistinguishesCrashBoundariesAndKeepsEvidence(t *testing.T) {
	p, _, _ := preparedCaptureFixture(t)
	layout := p.Layout()
	binding := capturePlacementBinding{PlanSHA256: strings.Repeat("1", 64), ObservingPlanSHA256: strings.Repeat("2", 64),
		ReleaseSHA256: strings.Repeat("3", 64), DockerDaemon: "reviewed-engine"}
	record := captureTransition{Format: captureTransitionFormat, Installation: p.Installation, Binding: binding,
		BindingSHA256: sha256Hex(renderJSON(binding)), ReportSHA256: strings.Repeat("4", 64),
		ReviewSHA256: strings.Repeat("5", 64)}
	files := map[string][]byte{
		filepath.Join(layout.GatewayState, "pending.fixture"):    []byte("queued capture evidence"),
		filepath.Join(layout.PlatformState, "committed.fixture"): []byte("committed capture evidence"),
		filepath.Join(layout.sizingState(), "counts.fixture"):    []byte("prior observation aggregate"),
	}
	for path, data := range files {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	observer := captureObservedState{PlacementSHA256: record.BindingSHA256,
		ObservingRoute: true, ObservingPlanSHA256: binding.ObservingPlanSHA256}
	staged := observer
	staged.StagedReady = true
	switched := staged
	switched.ObservingRoute, switched.CaptureRoute = false, true
	confirmed := switched
	confirmed.CaptureReceiptVerified = true
	drift := confirmed
	drift.PlacementSHA256 = "changed"
	prematureAuthority := confirmed
	prematureAuthority.AgentAuthority = true
	rolledBack := observer
	rolledBack.CaptureEvidenceRetained = true
	for _, tc := range []struct {
		name     string
		phase    capturePhase
		actual   captureObservedState
		decision captureRecoveryDecision
	}{
		{"before staged services", captureStageIntent, observer, captureStage},
		{"after stage before checkpoint", captureStageIntent, staged, captureMarkStaged},
		{"before switch intent", captureStaged, staged, captureRecordSwitch},
		{"before routing switch", captureSwitchIntent, staged, captureSwitch},
		{"after routing switch but no receipt", captureSwitchIntent, switched, captureRecordRollback},
		{"after receipt before confirmation", captureSwitchIntent, confirmed, captureMarkVerified},
		{"placement drifts after switch", captureSwitchIntent, drift, captureRecordRollback},
		{"agent authority enabled before confirmation", captureSwitchIntent, prematureAuthority, captureRecordRollback},
		{"after confirmation awaits separate authority review", captureConfirmed, confirmed, captureAwaitAuthority},
		{"rollback intent before route restored", captureRollback, switched, captureRestoreObserver},
		{"route restored but capture evidence still unverified", captureRollback, observer, captureCheckEvidence},
		{"observer and evidence verified before rollback checkpoint", captureRollback, rolledBack, captureMarkRollback},
		{"after rollback checkpoint", captureRolledBack, rolledBack, captureDone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record.Phase = tc.phase
			if err := saveCaptureTransition(layout, record); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				reloaded, err := loadCaptureTransition(layout, p.Installation)
				if err != nil {
					t.Fatal(err)
				}
				if action := reloaded.recoveryDecision(tc.actual); action != tc.decision {
					t.Fatalf("reopen chose %q, want %q", action, tc.decision)
				}
			}
		})
	}
	for path, want := range files {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("local recovery must preserve the observation and capture state")
		}
	}
	record.Phase = captureSwitchIntent
	if err := saveCaptureTransition(layout, record); err != nil {
		t.Fatal(err)
	}
	if err := AuthorizeActivation(t.Context(), p, nil, "", ObservationReportInputs{}, p.Installation); err == nil ||
		!strings.Contains(err.Error(), "capture checkpoint requires") {
		t.Fatalf("an unfinished checkpoint was not refused by the installed command: %v", err)
	}
	for name, op := range map[string]func() error{
		"prepare": func() error { return Prepare(p, nil, io.Discard) },
		"cutover": func() error { return Cutover(p, nil, CutoverOptions{}, io.Discard) },
		"revert":  func() error { return RevertCutover(p, io.Discard) },
	} {
		if err := op(); err == nil || !strings.Contains(err.Error(), "capture checkpoint requires") {
			t.Fatalf("%s did not hold the unresolved capture transaction: %v", name, err)
		}
	}
	record.Binding.DockerDaemon = "edited"
	if err := os.WriteFile(layout.captureCheckpoint(), renderJSON(record), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCaptureTransition(layout, p.Installation); err == nil {
		t.Fatal("an altered checkpoint binding was accepted")
	}
}

type captureRetryFixture struct {
	state     captureObservedState
	switchErr error
}

func (f *captureRetryFixture) observe(_ context.Context, c captureTransition) (captureObservedState, error) {
	state := f.state
	state.PlacementSHA256, state.ObservingPlanSHA256 = c.BindingSHA256, c.Binding.ObservingPlanSHA256
	return state, nil
}

func (f *captureRetryFixture) stage(context.Context, captureTransition) error {
	f.state.StagedReady = true
	return nil
}

func (f *captureRetryFixture) switchRoute(context.Context, captureTransition) error {
	f.state.ObservingRoute = false
	f.state.CaptureRoute = true
	f.state.CaptureReceiptVerified = f.switchErr == nil
	return f.switchErr
}

func (f *captureRetryFixture) restoreObserver(context.Context, captureTransition) error {
	f.state.ObservingRoute = true
	f.state.CaptureRoute, f.state.StagedReady, f.state.CaptureReceiptVerified = false, false, false
	return nil
}

func (f *captureRetryFixture) verifyPreservedEvidence(context.Context, captureTransition) error {
	f.state.CaptureEvidenceRetained = true
	return nil
}

func TestCaptureExecutorNewReviewAfterVerifiedRollback(t *testing.T) {
	layout := Layout{Root: t.TempDir()}
	first := fixtureCaptureReview()
	next := first
	next.ReportSHA256 = strings.Repeat("6", 64)
	f := &captureRetryFixture{state: captureObservedState{ObservingRoute: true}}
	if err := executeCaptureTransition(t.Context(), layout, first, false, f); err != nil {
		t.Fatal(err)
	}
	if err := executeCaptureTransition(t.Context(), layout, next, false, f); err == nil {
		t.Fatal("replaced the unresolved first review")
	}
	if err := executeCaptureTransition(t.Context(), layout, first, true, f); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(layout.captureCheckpoint())
	if err != nil {
		t.Fatal(err)
	}
	if err := executeCaptureTransition(t.Context(), layout, first, false, f); !errors.Is(err, errCaptureRolledBack) {
		t.Fatalf("first review replay: %v", err)
	}
	// Simulate an interruption immediately after persisting the old record
	// and before replacing the current checkpoint.
	rolledBack, err := loadCaptureTransition(layout, first.Installation)
	if err != nil {
		t.Fatal(err)
	}
	if err := archiveCaptureRollback(layout, *rolledBack); err != nil {
		t.Fatal(err)
	}
	if err := executeCaptureTransition(t.Context(), layout, next, false, f); err != nil {
		t.Fatal(err)
	}
	if old, err := os.ReadFile(layout.captureHistory(first)); err != nil || !bytes.Equal(old, original) {
		t.Fatalf("prior rollback changed: %s, %v", old, err)
	}
	if err := executeCaptureTransition(t.Context(), layout, next, true, f); err != nil {
		t.Fatal(err)
	}
	if err := executeCaptureTransition(t.Context(), layout, first, false, f); err == nil ||
		!strings.Contains(err.Error(), "already been rolled back") {
		t.Fatalf("archived review replay: %v", err)
	}
}

func TestCaptureExecutorRestoresObserverWhenSwitchReturnsError(t *testing.T) {
	layout, review := Layout{Root: t.TempDir()}, fixtureCaptureReview()
	failure := errors.New("fixture capture probe lost its receipt")
	f := &captureRetryFixture{state: captureObservedState{ObservingRoute: true}, switchErr: failure}
	err := executeCaptureTransition(t.Context(), layout, review, false, f)
	if !errors.Is(err, failure) || !errors.Is(err, errCaptureRolledBack) {
		t.Fatalf("switch failure was not retained with verified rollback: %v", err)
	}
	current, err := loadCaptureTransition(layout, review.Installation)
	if err != nil || current == nil || current.Phase != captureRolledBack || !f.state.ObservingRoute ||
		f.state.CaptureRoute || !f.state.CaptureEvidenceRetained {
		t.Fatalf("old route or retained evidence is unresolved: %+v, %v", current, err)
	}
}
