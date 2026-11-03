package producerhistory

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

var scope = Scope{Epoch: "settlefixture000001", Target: "shop", Producer: "sensor-1"}

func remote(inc string, floor uint64) contract.ProducerState {
	return contract.ProducerState{Target: scope.Target, Producer: scope.Producer, RestoreIncarnation: inc, Epochs: []contract.ProducerEpoch{{Epoch: scope.Epoch, Target: scope.Target, Producer: scope.Producer, ReplayFloor: floor}}}
}
func persisted(t *testing.T, s State) State {
	t.Helper()
	b, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	var out State
	if e = json.Unmarshal(b, &out); e != nil {
		t.Fatal(e)
	}
	return out
}

func TestSettlementRequestSurvivesRestartAndLostReply(t *testing.T) {
	var s State
	req, err := s.Prepare(remote("", 0), scope, 5000)
	if err != nil || req.SettledThrough != Span || s.From != 1 {
		t.Fatalf("prepare %+v %v", req, err)
	}
	s = persisted(t, s)
	again, err := s.Prepare(remote("", Span), scope, 5000)
	if err != nil || !reflect.DeepEqual(req, again) {
		t.Fatalf("lost reply changed request: %+v %v", again, err)
	}
	wrong := contract.SettlementReceipt{Format: contract.FormatSettlementReceipt, Epoch: scope.Epoch, ReplayFloor: Span + 1, SettledAt: time.Now()}
	if s.Confirm(*req, wrong) == nil || s.Pending == nil {
		t.Fatal("accepted a mismatched receipt")
	}
	wrong.ReplayFloor = Span
	if err = s.Confirm(*req, wrong); err != nil {
		t.Fatal(err)
	}
	next, err := s.Prepare(remote("", Span), scope, 5000)
	if err != nil || next.SettledThrough != 2*Span || next.IdempotencyKey == req.IdempotencyKey {
		t.Fatalf("next %+v %v", next, err)
	}
}

func TestRestoreReconcilesOnlyDurablyTerminalMembership(t *testing.T) {
	var s State
	old, _ := s.Prepare(remote("", 10), scope, 20)
	req, err := s.Prepare(remote("restored", 0), scope, 20)
	if err != nil || req.IdempotencyKey == old.IdempotencyKey || len(req.Absent) != 0 {
		t.Fatalf("restore %+v %v", req, err)
	}
	if err = s.Refine(*req, []Missing{{21, 21}}, 20); err == nil {
		t.Fatal("declared unallocated history lost")
	}
	if err = s.Refine(*req, []Missing{{2, 3}}, 5); err == nil {
		t.Fatal("crossed a pending outbox record")
	}
	if err = s.Refine(*req, []Missing{{2, 3}, {4, 4}, {8, 9}}, 20); err != nil {
		t.Fatal(err)
	}
	refined, _ := s.Prepare(remote("restored", 0), scope, 20)
	if refined.IdempotencyKey == req.IdempotencyKey || len(refined.Absent) != 2 || refined.Absent[0].From != 2 || refined.Absent[0].To != 4 || refined.Absent[0].Reason != contract.AbsentLost {
		t.Fatalf("refinement %+v", refined)
	}
	foreign := remote("restored", 0)
	foreign.Target = "other"
	if _, err = s.Prepare(foreign, scope, 20); err == nil {
		t.Fatal("accepted foreign scope")
	}
	if _, err = s.Prepare(remote("restored", 0), scope, 19); err == nil {
		t.Fatal("pending request crossed a newly pending row")
	}
}

func TestFragmentedMissingMembershipRemainsBounded(t *testing.T) {
	var s State
	req, _ := s.Prepare(remote("", 0), scope, Span)
	var holes []Missing
	for i := uint64(1); len(holes) < contract.MaxAbsentIntervals; i += 2 {
		holes = append(holes, Missing{i, i})
	}
	if err := s.Refine(*req, holes, Span); err != nil {
		t.Fatal(err)
	}
	if len(s.Pending.Absent) != contract.MaxAbsentIntervals || s.Pending.SettledThrough != 511 {
		t.Fatalf("unbounded refinement %+v", s.Pending)
	}
	if err := s.Pending.Validate(); err != nil {
		t.Fatal(err)
	}
}

func FuzzMissingSettlementMembership(f *testing.F) {
	f.Add(`[{"from_sequence":1,"to_sequence":4}]`)
	f.Add(`[{"from_sequence":18446744073709551615,"to_sequence":18446744073709551615}]`)
	f.Add(`[{"from_sequence":0,"to_sequence":2}]`)
	f.Fuzz(func(t *testing.T, data string) {
		missing, err := DecodeMissing(map[string]string{"missing_intervals": data})
		if err != nil {
			return
		}
		var s State
		req, err := s.Prepare(remote("", 0), scope, Span)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.Refine(*req, missing, Span); err == nil {
			if err = s.Pending.Validate(); err != nil {
				t.Fatal(err)
			}
			if s.Pending.SettledThrough > Span || s.Pending.SettledThrough == 0 {
				t.Fatal("refinement escaped its allocated prefix")
			}
		}
	})
}
