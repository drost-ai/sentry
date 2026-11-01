package sensorctl

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/drost-ai/sentry/internal/durable"
)

// StateFormat identifies the local record of an installation's lifecycle.
// Version 1 states (no operation record) are read and rewritten as v2.
const (
	StateFormat   = "drost.sentry.sensor-state.v2"
	stateFormatV1 = "drost.sentry.sensor-state.v1"
)

// OwnedObject is an object a lifecycle operation created or updated.
type OwnedObject struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Path      string `json:"path"`
	UID       string `json:"uid"`
	// OutcomeUnknown marks a mutation that got no definite answer (no
	// response, or a server error): the object may exist. The next
	// operation resolves it by its labels.
	OutcomeUnknown bool `json:"outcome_unknown,omitempty"`
	// Deleting marks an accepted deletion whose completion is not yet
	// confirmed (finalizers, background deletion).
	Deleting bool `json:"deleting,omitempty"`
}

// OwnedProducer is a sensor source and its credential.
type OwnedProducer struct {
	Source
	PrincipalID string `json:"principal_id"`
}

// Operation is the lifecycle operation that last changed the state. It is
// written before its first side effect, and its step before each mutation,
// so an interrupted operation leaves a record of everything it may have
// done.
type Operation struct {
	Kind       string     `json:"kind"` // apply | rotate | remove
	PlanDigest string     `json:"plan_digest,omitempty"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	// Status is in_progress, complete, failed or pending_deletion.
	Status string `json:"status"`
	// Step is the mutation in flight (empty between steps).
	Step  string `json:"step,omitempty"`
	Error string `json:"error,omitempty"`
}

// Operation statuses.
const (
	OpInProgress      = "in_progress"
	OpComplete        = "complete"
	OpFailed          = "failed"
	OpPendingDeletion = "pending_deletion"
)

// State is the local record of what this installation owns (no secret
// values).
type State struct {
	Format       string    `json:"format"`
	Installation string    `json:"installation"`
	Cluster      string    `json:"cluster"`
	PlanDigest   string    `json:"plan_digest"`
	AppliedAt    time.Time `json:"applied_at"`
	// ChangedAt is the last apply or rotation: verification accepts only
	// evidence the agents produced after it.
	ChangedAt time.Time       `json:"changed_at"`
	Objects   []OwnedObject   `json:"objects"`
	Producers []OwnedProducer `json:"producers"`
	// Previous is the plan applied before this one (for rollback).
	Previous  *Plan      `json:"previous,omitempty"`
	Current   *Plan      `json:"current,omitempty"`
	Operation *Operation `json:"operation,omitempty"`
	// Enrollment is the platform enrollment binding this installation
	// registered for its node agents.
	Enrollment string `json:"enrollment,omitempty"`
	// Removed marks a removed installation: its sources are retired and
	// Objects holds only what removal keeps (the namespace, which may hold
	// objects this installation does not own, and the spool key Secrets
	// until PurgeKeys).
	Removed   bool       `json:"removed,omitempty"`
	RemovedAt *time.Time `json:"removed_at,omitempty"`
}

func (s *State) object(path string) *OwnedObject {
	for i := range s.Objects {
		if s.Objects[i].Path == path {
			return &s.Objects[i]
		}
	}
	return nil
}

// putObject records o, replacing any record at its path.
func (s *State) putObject(o OwnedObject) {
	if cur := s.object(o.Path); cur != nil {
		*cur = o
		return
	}
	s.Objects = append(s.Objects, o)
}

func (s *State) dropObject(path string) {
	out := s.Objects[:0]
	for _, o := range s.Objects {
		if o.Path != path {
			out = append(out, o)
		}
	}
	s.Objects = out
}

func (s *State) producer(target, producer string) *OwnedProducer {
	for i := range s.Producers {
		if s.Producers[i].Target == target && s.Producers[i].Producer == producer {
			return &s.Producers[i]
		}
	}
	return nil
}

func (s *State) putProducer(op OwnedProducer) {
	for i := range s.Producers {
		if s.Producers[i].Target == op.Target && s.Producers[i].Producer == op.Producer {
			s.Producers[i] = op
			return
		}
	}
	s.Producers = append(s.Producers, op)
}

func (s *State) dropProducer(target, producer string) {
	out := s.Producers[:0]
	for _, op := range s.Producers {
		if op.Target != target || op.Producer != producer {
			out = append(out, op)
		}
	}
	s.Producers = out
}

// LoadState reads the state file (nil when absent).
func LoadState(p *Profile) (*State, error) {
	data, err := os.ReadFile(p.Path(p.StateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s, err := ParseState(data, p.Installation)
	if err != nil {
		return nil, fmt.Errorf("state file %s: %w", p.StateFile, err)
	}
	return s, nil
}

// ParseState decodes a state document (v1 or v2) of installation.
func ParseState(data []byte, installation string) (*State, error) {
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	switch s.Format {
	case StateFormat:
	case stateFormatV1:
		s.Format = StateFormat
	default:
		return nil, fmt.Errorf("format %q is not %s", s.Format, StateFormat)
	}
	if s.Installation != installation {
		return nil, fmt.Errorf("it belongs to installation %s, the profile names %s", s.Installation, installation)
	}
	return &s, nil
}

// saveState replaces the state file durably: the new content is synced
// before the rename and the directory after it, so a crash leaves either
// the previous or the new record, never a torn one.
func saveState(p *Profile, s *State) error {
	data, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	return writeDurable(p.Path(p.StateFile), data)
}

func writeDurable(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := durable.SyncFiles([]*os.File{f}); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return durable.SyncDirs([]string{filepath.Dir(path)})
}

// ErrBusy means another lifecycle operation holds the installation's lock.
var ErrBusy = errors.New("another drostctl sensor operation on this installation is running (its lock is held)")

// lockState takes the installation's exclusive lock (next to the state
// file) for one lifecycle operation; the kernel releases it if drostctl
// dies.
func lockState(p *Profile) (func(), error) {
	f, err := os.OpenFile(p.Path(p.StateFile)+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// begin records op as the state's operation before its first side effect.
func begin(p *Profile, s *State, kind, planDigest string) error {
	s.Operation = &Operation{Kind: kind, PlanDigest: planDigest, StartedAt: time.Now().UTC(), Status: OpInProgress}
	return saveState(p, s)
}

// finish records the operation's outcome.
func finish(p *Profile, s *State, status string, cause error) error {
	if s.Operation == nil {
		return nil
	}
	now := time.Now().UTC()
	s.Operation.Status, s.Operation.Step, s.Operation.FinishedAt = status, "", &now
	if cause != nil {
		s.Operation.Error = cause.Error()
	} else {
		s.Operation.Error = ""
	}
	return saveState(p, s)
}
