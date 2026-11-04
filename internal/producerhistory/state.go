// Package producerhistory reconciles a producer's durably terminal prefix
// with the platform's restore-fenced replay history. It never acknowledges
// evidence or removes a pending record from an outbox.
package producerhistory

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"

	"github.com/drost-ai/sentry/internal/contract"
)

// Span bounds each autonomous settlement, independently of the larger API
// limit. One request per second can keep up with the E05 producer envelope.
const Span uint64 = 1024

// State is persisted in the spool before sending. Retrying after a lost
// response uses the same body and key, even after a process restart.
type State struct {
	From    uint64                       `json:"from_sequence,omitempty"`
	Pending *contract.ProducerSettlement `json:"pending,omitempty"`
}

type Scope struct{ Epoch, Target, Producer string }

var ErrEpochUnregistered = errors.New("settlement epoch is not registered")

func Floor(remote contract.ProducerState, scope Scope) (uint64, error) {
	if remote.Target != scope.Target || remote.Producer != scope.Producer {
		return 0, errors.New("settlement state belongs to another source")
	}
	for _, e := range remote.Epochs {
		if e.Epoch == scope.Epoch {
			if e.Target != scope.Target || e.Producer != scope.Producer {
				return 0, errors.New("settlement epoch belongs to another source")
			}
			return e.ReplayFloor, nil
		}
	}
	return 0, ErrEpochUnregistered
}

func (s *State) Prepare(remote contract.ProducerState, scope Scope, terminal uint64) (*contract.ProducerSettlement, error) {
	floor, err := Floor(remote, scope)
	if err != nil {
		return nil, err
	}
	if s.Pending != nil && (s.Pending.Epoch != scope.Epoch || s.Pending.RestoreIncarnation != remote.RestoreIncarnation) {
		// Recovery rewinds platform history. The source will replay what it still
		// has; any terminal records the restored platform lacks must be stated.
		s.Pending = nil
		s.From = 0
	}
	if s.Pending != nil {
		if s.From == 0 || s.From > s.Pending.SettledThrough || s.Pending.SettledThrough-s.From >= Span {
			return nil, errors.New("invalid persisted settlement span")
		}
		if err := s.Pending.Validate(); err != nil {
			return nil, err
		}
		if terminal < s.Pending.SettledThrough {
			return nil, errors.New("pending settlement crosses a nonterminal outbox record")
		}
		return clone(s.Pending), nil
	}
	if terminal <= floor {
		return nil, nil
	}
	end := terminal
	if terminal-floor > Span {
		end = floor + Span
	}
	s.From = floor + 1
	s.Pending = &contract.ProducerSettlement{Format: contract.FormatProducerSettlement, Epoch: scope.Epoch, SettledThrough: end,
		RestoreIncarnation: remote.RestoreIncarnation, IdempotencyKey: "settle-" + contract.NewEpoch()}

	if slices.Contains(remote.SettlementFormats, contract.FormatProducerSettlementV2) {
		s.Pending.Format = contract.FormatProducerSettlementV2
		s.Pending.IdempotencyKey = contract.BoundedSettlementKey(end)
	}
	return clone(s.Pending), nil
}

func clone(r *contract.ProducerSettlement) *contract.ProducerSettlement {
	out := *r
	out.Absent = append([]contract.AbsentInterval(nil), r.Absent...)
	return &out
}
func (s *State) matches(r contract.ProducerSettlement) bool {
	return s.Pending != nil && reflect.DeepEqual(*s.Pending, r)
}

// Missing is a platform-reported absent membership interval, not a loss
// assertion. Only the source's terminal-prefix check authorizes declaring it.
type Missing struct {
	From uint64 `json:"from_sequence"`
	To   uint64 `json:"to_sequence"`
}

func (s *State) Refine(r contract.ProducerSettlement, missing []Missing, terminal uint64, classify ...func(uint64) (string, error)) error {
	if !s.matches(r) {
		return errors.New("settlement request changed")
	}
	if s.From == 0 || r.SettledThrough < s.From || r.SettledThrough-s.From >= Span {
		return errors.New("invalid persisted settlement span")
	}
	if terminal < r.SettledThrough {
		return errors.New("settlement crosses a pending outbox record")
	}
	if len(missing) == 0 || len(missing) > contract.MaxAbsentIntervals {
		return errors.New("invalid missing settlement intervals")
	}
	all := append([]contract.AbsentInterval(nil), r.Absent...)
	for _, m := range missing {
		if m.From < s.From || m.From > m.To || m.To > r.SettledThrough {
			return errors.New("missing settlement interval is outside the terminal request")
		}
		for seq := m.From; ; seq++ {
			reason := contract.AbsentLost
			if len(classify) > 0 && classify[0] != nil {
				var err error
				reason, err = classify[0](seq)
				if err != nil {
					return err
				}
			}
			if reason != contract.AbsentLost && reason != contract.AbsentRejected && reason != contract.AbsentAbandoned {
				return errors.New("invalid terminal disposition")
			}
			detail := "terminal record absent from this platform history; source no longer retains a replayable copy"
			if reason == contract.AbsentRejected {
				detail = "platform permanently refused this source record; it will not be resubmitted"
			}
			all = append(all, contract.AbsentInterval{From: seq, To: seq, Reason: reason, Detail: detail})
			if seq == m.To {
				break
			}
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].From < all[j].From })
	merged := []contract.AbsentInterval{}
	for _, a := range all {
		if len(merged) > 0 && a.From <= merged[len(merged)-1].To && a.Reason != merged[len(merged)-1].Reason {
			return errors.New("contradictory terminal dispositions")
		}
		if len(merged) > 0 && a.Reason == merged[len(merged)-1].Reason && (a.From <= merged[len(merged)-1].To || a.From-merged[len(merged)-1].To == 1) {
			merged[len(merged)-1].To = max(merged[len(merged)-1].To, a.To)
		} else {
			merged = append(merged, a)
		}
	}
	if reflect.DeepEqual(merged, r.Absent) {
		return errors.New("settlement reconciliation made no progress")
	}
	if len(merged) >= contract.MaxAbsentIntervals {
		merged = merged[:contract.MaxAbsentIntervals]
		r.SettledThrough = merged[len(merged)-1].To
	}
	r.Absent = merged
	// The previous request was explicitly refused. A v2 key names its prefix;
	// refinement can change the body only before that prefix is accepted.
	if r.Format == contract.FormatProducerSettlementV2 {
		r.IdempotencyKey = contract.BoundedSettlementKey(r.SettledThrough)
	} else {
		r.IdempotencyKey = "settle-" + contract.NewEpoch()
	}
	if err := r.Validate(); err != nil {
		return err
	}
	s.Pending = &r
	return nil
}

func (s *State) Confirm(r contract.ProducerSettlement, receipt contract.SettlementReceipt) error {
	if !s.matches(r) {
		return errors.New("settlement request changed")
	}
	if receipt.Format != contract.FormatSettlementReceipt || receipt.Epoch != r.Epoch || receipt.RestoreIncarnation != r.RestoreIncarnation || receipt.ReplayFloor != r.SettledThrough || receipt.SettledAt.IsZero() {
		return errors.New("settlement receipt does not match its request")
	}
	s.Pending = nil
	s.From = 0
	return nil
}

// Rebase follows an explicit settlement_regression refusal, not an unknown
// outcome. Accepted keys are answered before the platform checks regression.
func (s *State) Rebase(r contract.ProducerSettlement) error {
	if !s.matches(r) {
		return errors.New("settlement request changed")
	}
	s.Pending = nil
	s.From = 0
	return nil
}

func DecodeMissing(details map[string]string) ([]Missing, error) {
	if _, ok := details["missing_intervals"]; !ok {
		// Earlier settlement-capable platforms report only the first missing
		// sequence. Recovery still works, one verified hole at a time.
		seq, err := strconv.ParseUint(details["sequence"], 10, 64)
		if err != nil || seq == 0 {
			return nil, errors.New("invalid missing settlement sequence")
		}
		return []Missing{{From: seq, To: seq}}, nil
	}
	if len(details["missing_intervals"]) > 32<<10 {
		return nil, errors.New("settlement membership response exceeds its bound")
	}
	var out []Missing
	if err := json.Unmarshal([]byte(details["missing_intervals"]), &out); err != nil {
		return nil, fmt.Errorf("invalid settlement membership response: %w", err)
	}
	if len(out) == 0 || len(out) > contract.MaxAbsentIntervals {
		return nil, errors.New("invalid settlement membership count")
	}
	return out, nil
}
