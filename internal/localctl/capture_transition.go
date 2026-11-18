package localctl

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const captureTransitionFormat = "drost.sentry.capture-transition.v1"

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
	path := l.captureCheckpoint()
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

func (p *Profile) refuseUnresolvedCaptureCheckpoint() error {
	checkpoint, err := loadCaptureTransition(p.Layout(), p.Installation)
	if err != nil {
		return fmt.Errorf("verify capture checkpoint before continuing: %w", err)
	}
	if checkpoint != nil && checkpoint.Phase != captureRolledBack {
		return errors.New("capture checkpoint requires independent recovery; this release has no capture transition executor")
	}
	return nil
}
