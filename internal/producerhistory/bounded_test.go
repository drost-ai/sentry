package producerhistory

import (
	"encoding/json"
	"github.com/drost-ai/sentry/internal/contract"
	"reflect"
	"testing"
)

func TestBoundedNegotiationKeepsPersistedLegacyRequest(t *testing.T) {
	scope := Scope{Epoch: "0123456789abcdef", Target: "demo", Producer: "gw-1"}
	remote := contract.ProducerState{Target: scope.Target, Producer: scope.Producer, Epochs: []contract.ProducerEpoch{{Target: scope.Target, Producer: scope.Producer, Epoch: scope.Epoch}}}
	var s State
	old, err := s.Prepare(remote, scope, 5)
	if err != nil {
		t.Fatal(err)
	}
	remote.SettlementFormats = []string{contract.FormatProducerSettlement, contract.FormatProducerSettlementV2}
	raw, _ := json.Marshal(s)
	var restored State
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	again, err := restored.Prepare(remote, scope, 7)
	if err != nil || !reflect.DeepEqual(old, again) || again.Format != contract.FormatProducerSettlement {
		t.Fatalf("pending legacy request rewritten: %+v %v", again, err)
	}
	if err := restored.Rebase(*again); err != nil {
		t.Fatal(err)
	}
	next, err := restored.Prepare(remote, scope, 7)
	if err != nil || next.Format != contract.FormatProducerSettlementV2 || next.IdempotencyKey != contract.BoundedSettlementKey(7) {
		t.Fatalf("not negotiated: %+v %v", next, err)
	}
	if err := restored.Refine(*next, []Missing{{From: 1, To: 7}}, 7); err != nil {
		t.Fatal(err)
	}
	refined, err := restored.Prepare(remote, scope, 7)
	if err != nil || refined.IdempotencyKey != next.IdempotencyKey || len(refined.Absent) != 1 {
		t.Fatalf("refinement broke canonical key: %+v %v", refined, err)
	}
	// A capability disappearing cannot rewrite an already persisted v2 request.
	remote.SettlementFormats = nil
	again, err = restored.Prepare(remote, scope, 7)
	if err != nil || !reflect.DeepEqual(refined, again) {
		t.Fatalf("pending bounded request rewritten: %+v %v", again, err)
	}
}
