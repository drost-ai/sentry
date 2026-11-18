package localctl

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The current release has no writer/executor for starting a capture
// transaction. This durable write is used by local recovery controls.
// A caller must own the existing installation operation lock.
func saveCaptureTransition(l Layout, c captureTransition) error {
	if err := c.validate(c.Installation); err != nil {
		return err
	}
	return writeFile(l.captureCheckpoint(), renderJSON(c), 0600, true)
}

type captureObservedState struct {
	PlacementSHA256         string
	ObservingPlanSHA256     string
	ObservingRoute          bool
	StagedReady             bool
	CaptureRoute            bool
	CaptureReceiptVerified  bool
	AgentAuthority          bool
	CaptureEvidenceRetained bool
}

type captureRecoveryDecision string

const (
	captureInspectAgain    captureRecoveryDecision = "inspect_again"
	captureStage           captureRecoveryDecision = "stage_without_capture_or_authority"
	captureMarkStaged      captureRecoveryDecision = "record_staged"
	captureRecordSwitch    captureRecoveryDecision = "record_switch_intent"
	captureSwitch          captureRecoveryDecision = "switch_routing_without_authority"
	captureMarkVerified    captureRecoveryDecision = "record_capture_confirmed"
	captureAwaitAuthority  captureRecoveryDecision = "require_separate_authority_review"
	captureRecordRollback  captureRecoveryDecision = "record_rollback_intent"
	captureRestoreObserver captureRecoveryDecision = "restore_reviewed_observer_and_preserve_capture_state"
	captureCheckEvidence   captureRecoveryDecision = "verify_queued_and_committed_evidence_retained"
	captureMarkRollback    captureRecoveryDecision = "record_verified_rollback"
	captureDone            captureRecoveryDecision = "observing_rollback_complete"
)

// recoveryDecision models the next action based on observed effects. It
// never executes it. Unknown capture state cannot confirm capture, and
// the observer is restored before a rollback can be confirmed.
func (c captureTransition) recoveryDecision(s captureObservedState) captureRecoveryDecision {
	observerReady := s.ObservingRoute && s.ObservingPlanSHA256 == c.Binding.ObservingPlanSHA256
	placementMatches := s.PlacementSHA256 == c.BindingSHA256
	if c.Phase == captureRollback {
		if !observerReady || s.CaptureRoute || s.AgentAuthority {
			return captureRestoreObserver
		}
		if !s.CaptureEvidenceRetained {
			return captureCheckEvidence
		}
		return captureMarkRollback
	}
	if c.Phase == captureRolledBack {
		if observerReady && !s.CaptureRoute && !s.AgentAuthority && s.CaptureEvidenceRetained {
			return captureDone
		}
		return captureInspectAgain
	}
	if !placementMatches || s.AgentAuthority {
		return captureRecordRollback
	}
	if c.Phase == captureStageIntent || c.Phase == captureStaged {
		if s.CaptureRoute || !observerReady {
			return captureRecordRollback
		}
		if !s.StagedReady {
			if c.Phase == captureStaged {
				return captureRecordRollback
			}
			return captureStage
		}
		if c.Phase == captureStageIntent {
			return captureMarkStaged
		}
		return captureRecordSwitch
	}
	if c.Phase == captureSwitchIntent {
		if s.StagedReady && s.CaptureRoute && !s.ObservingRoute && s.CaptureReceiptVerified {
			return captureMarkVerified
		}
		if s.StagedReady && !s.CaptureRoute && observerReady {
			return captureSwitch
		}
		return captureRecordRollback
	}
	if c.Phase == captureConfirmed && s.StagedReady && s.CaptureRoute && !s.ObservingRoute && s.CaptureReceiptVerified {
		return captureAwaitAuthority
	}
	return captureRecordRollback
}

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
		!strings.Contains(err.Error(), "no capture transition executor") {
		t.Fatalf("an unfinished checkpoint was not refused by the installed command: %v", err)
	}
	record.Binding.DockerDaemon = "edited"
	if err := os.WriteFile(layout.captureCheckpoint(), renderJSON(record), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCaptureTransition(layout, p.Installation); err == nil {
		t.Fatal("an altered checkpoint binding was accepted")
	}
}
