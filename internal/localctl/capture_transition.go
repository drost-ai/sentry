package localctl

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const captureTransitionFormat = "drost.sentry.capture-transition.v1"

var errCaptureRolledBack = errors.New("capture activation rolled back to the reviewed observing route")

type capturePhase string

const (
	captureStageIntent  capturePhase = "stage_intent"
	captureStaged       capturePhase = "staged"
	captureSwitchIntent capturePhase = "switch_intent"
	captureConfirmed    capturePhase = "capture_confirmed"
	captureRollback     capturePhase = "rollback_intent"
	captureRolledBack   capturePhase = "rollback_verified"
)

type captureTransition struct {
	Format           string                  `json:"format"`
	Installation     string                  `json:"installation"`
	Phase            capturePhase            `json:"phase"`
	Binding          capturePlacementBinding `json:"placement_binding"`
	BindingSHA256    string                  `json:"placement_binding_sha256"`
	ReportSHA256     string                  `json:"fit_report_sha256"`
	ReviewSHA256     string                  `json:"approved_fit_evidence_sha256"`
	ProfileSHA256    string                  `json:"profile_sha256,omitempty"`
	ObservationStart int64                   `json:"observation_start_unix,omitempty"`
	ObservationStore string                  `json:"observation_store,omitempty"`
	StagedPostgresID string                  `json:"staged_postgres_id,omitempty"`
}

func (c captureTransition) validate(installation string) error {
	if c.Format != captureTransitionFormat || c.Installation != installation ||
		c.BindingSHA256 != sha256Hex(renderJSON(c.Binding)) ||
		!captureDigest(c.Binding.PlanSHA256) || !captureDigest(c.Binding.ObservingPlanSHA256) ||
		!captureDigest(c.Binding.ReleaseSHA256) || !captureDigest(c.ReportSHA256) || !captureDigest(c.ReviewSHA256) ||
		(c.StagedPostgresID != "" && !captureDigest(c.StagedPostgresID)) {
		return errors.New("capture checkpoint has an invalid installation or reviewed binding")
	}
	if c.ProfileSHA256 != "" {
		if !captureDigest(c.ProfileSHA256) {
			return errors.New("capture checkpoint has an invalid reviewed profile")
		}
		if _, err := persistedObservation(ActivationObserving, c.ObservationStart, c.ObservationStore); err != nil {
			return err
		}
	}
	switch c.Phase {
	case captureStageIntent, captureStaged, captureSwitchIntent, captureConfirmed, captureRollback, captureRolledBack:
		return nil
	default:
		return errors.New("unknown capture checkpoint phase")
	}
}

func captureDigest(v string) bool {
	if len(v) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(v)
	return err == nil && hex.EncodeToString(decoded) == v
}

func (l Layout) captureCheckpoint() string {
	return filepath.Join(l.Root, "capture-transition.json")
}

func loadCaptureTransition(l Layout, installation string) (*captureTransition, error) {
	return readCaptureTransition(l.captureCheckpoint(), installation)
}

func readCaptureTransition(path, installation string) (*captureTransition, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Getuid()) || st.Mode&0077 != 0 {
		return nil, errors.New("capture checkpoint must be an installer-owned private regular file")
	}
	c, err := decodePlacementDocument[captureTransition](file)
	if err != nil {
		return nil, err
	}
	return &c, c.validate(installation)
}

// The history name is independent of the phase and staged process identity.
func (c captureTransition) reviewID() string {
	return sha256Hex(renderJSON([3]string{c.BindingSHA256, c.ReportSHA256, c.ReviewSHA256}))
}

func (l Layout) captureHistory(c captureTransition) string {
	return filepath.Join(l.Root, "capture-transition."+c.reviewID()+".json")
}

func archiveCaptureRollback(l Layout, c captureTransition) error {
	path := l.captureHistory(c)
	if err := os.Link(l.captureCheckpoint(), path); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		archived, err := readCaptureTransition(path, c.Installation)
		if err != nil {
			return err
		}
		if archived == nil || sha256Hex(renderJSON(*archived)) != sha256Hex(renderJSON(c)) {
			return errors.New("existing capture history differs from the verified rollback")
		}
	}
	return syncDir(l.Root)
}

func capturePosturePublished(p *Profile) (bool, error) {
	owned, err := LoadOwned(p)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	cp, err := LoadCheckpoints(p)
	if err != nil {
		return false, err
	}
	return owned.Installation == p.Installation && cp.Installation == p.Installation &&
		owned.Format == OwnedFormat && owned.Mode == p.Mode && captureDigest(owned.PlanDigest) && captureDigest(cp.PlanDigest) &&
		owned.Activation == ActivationActive && cp.Activation == ActivationActive &&
		owned.ObservationStart == 0 && owned.ObservationStore == "" && cp.ObservationStart == 0 &&
		cp.ObservationStore == "" && cp.NextObservationStart == 0, nil
}

func (p *Profile) refuseUnresolvedCaptureCheckpoint() error {
	checkpoint, err := loadCaptureTransition(p.Layout(), p.Installation)
	if err != nil {
		return fmt.Errorf("verify capture checkpoint before continuing: %w", err)
	}
	if checkpoint == nil || checkpoint.Phase == captureRolledBack {
		return nil
	}
	if checkpoint.Phase == captureConfirmed && p.activation == ActivationActive {
		published, err := capturePosturePublished(p)
		if err != nil || published {
			return err
		}
	}
	return errors.New("capture checkpoint requires recovery through the reviewed activation or rollback operation")
}

// The caller holds the installation operation lock for the entire transition.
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
	StagedPostgresID        string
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

// recoveryDecision verifies each observed effect before permitting the next one.
func (c captureTransition) recoveryDecision(s captureObservedState) captureRecoveryDecision {
	observerReady := s.ObservingRoute && s.ObservingPlanSHA256 == c.Binding.ObservingPlanSHA256
	placementMatches := s.PlacementSHA256 == c.BindingSHA256 &&
		(c.StagedPostgresID == "" || s.StagedPostgresID == c.StagedPostgresID)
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

// captureTransitionEffects observes the installation afresh after every
// effect. Its implementation owns the concrete service and route changes
// and verifies any evidence of a completed switch or rollback independently.
type captureTransitionEffects interface {
	observe(context.Context, captureTransition) (captureObservedState, error)
	stage(context.Context, captureTransition) error
	switchRoute(context.Context, captureTransition) error
	restoreObserver(context.Context, captureTransition) error
	verifyPreservedEvidence(context.Context, captureTransition) error
}

// executeCaptureTransition starts only after the caller has verified the
// fit, the owner review, and the current placement and acquired the operation
// lock. Reopening the same reviewed transaction never trusts the last phase
// as proof that a service change took effect.
func executeCaptureTransition(ctx context.Context, l Layout, reviewed captureTransition, rollback bool, effects captureTransitionEffects) error {
	if reviewed.Phase != captureStageIntent {
		return errors.New("capture review must bind a new stage intent")
	}
	if err := reviewed.validate(reviewed.Installation); err != nil {
		return err
	}
	current, err := loadCaptureTransition(l, reviewed.Installation)
	if err != nil {
		return err
	}
	if current == nil || current.reviewID() != reviewed.reviewID() {
		if rollback {
			return errors.New("rollback requires the exact review of the current capture transition")
		}
		if current != nil {
			if current.Phase != captureRolledBack {
				return errors.New("the durable capture transition belongs to a different reviewed fit or placement")
			}
		}
		if archived, err := readCaptureTransition(l.captureHistory(reviewed), reviewed.Installation); err != nil {
			return err
		} else if archived != nil {
			return errors.New("the reviewed capture attempt has already been rolled back")
		}
		state, err := effects.observe(ctx, reviewed)
		if err != nil {
			return err
		}
		if !state.ObservingRoute || state.ObservingPlanSHA256 != reviewed.Binding.ObservingPlanSHA256 ||
			state.PlacementSHA256 != reviewed.BindingSHA256 || state.AgentAuthority || state.CaptureRoute || state.StagedReady {
			return errors.New("initial capture transition requires the reviewed observing route and no staged or active capture")
		}
		if current != nil {
			if err := archiveCaptureRollback(l, *current); err != nil {
				return fmt.Errorf("retain the previous capture rollback: %w", err)
			}
		}
		if err := saveCaptureTransition(l, reviewed); err != nil {
			return err
		}
		current = &reviewed
	}

	savePhase := func(phase capturePhase, postgresID string) error {
		next := *current
		next.Phase = phase
		// An effect may record the PostgreSQL identity before starting
		// the writer. Carry it forward even when the next phase is rollback.
		if saved, err := loadCaptureTransition(l, current.Installation); err != nil {
			return err
		} else if saved != nil && saved.reviewID() == current.reviewID() {
			next.StagedPostgresID = saved.StagedPostgresID
		}
		if postgresID != "" {
			next.StagedPostgresID = postgresID
		}
		if err := saveCaptureTransition(l, next); err != nil {
			return err
		}
		current = &next
		return nil
	}
	if rollback && current.Phase != captureRollback && current.Phase != captureRolledBack {
		if err := savePhase(captureRollback, ""); err != nil {
			return err
		}
	}

	attempted := make(map[captureRecoveryDecision]bool)
	var switchErr error
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		saved, err := loadCaptureTransition(l, current.Installation)
		if err != nil {
			return err
		}
		if saved == nil || saved.Phase != current.Phase || saved.reviewID() != current.reviewID() {
			return errors.New("capture checkpoint changed during its locked operation")
		}
		current = saved

		state, err := effects.observe(ctx, *current)
		if err != nil {
			return fmt.Errorf("observe capture transition at %s: %w", current.Phase, err)
		}
		action := current.recoveryDecision(state)
		if attempted[action] {
			return fmt.Errorf("capture transition effect %s did not verify after execution", action)
		}
		attempted[action] = true
		switch action {
		case captureStage:
			err = effects.stage(ctx, *current)
		case captureMarkStaged:
			err = savePhase(captureStaged, state.StagedPostgresID)
		case captureRecordSwitch:
			err = savePhase(captureSwitchIntent, "")
		case captureSwitch:
			err = effects.switchRoute(ctx, *current)
			if err != nil && ctx.Err() == nil {
				switchErr = fmt.Errorf("capture switch failed: %w", err)
				err = savePhase(captureRollback, "")
			}
		case captureMarkVerified:
			err = savePhase(captureConfirmed, "")
		case captureRecordRollback:
			err = savePhase(captureRollback, "")
		case captureRestoreObserver:
			err = effects.restoreObserver(ctx, *current)
		case captureCheckEvidence:
			err = effects.verifyPreservedEvidence(ctx, *current)
		case captureMarkRollback:
			err = savePhase(captureRolledBack, "")
		case captureAwaitAuthority:
			return nil
		case captureDone:
			if rollback {
				return nil
			}
			return errors.Join(errCaptureRolledBack, switchErr)
		default:
			return errors.New("capture transition could not verify the live route and preserved evidence")
		}
		if err != nil {
			return errors.Join(switchErr, fmt.Errorf("capture transition at %s: %w", current.Phase, err))
		}
	}
}
