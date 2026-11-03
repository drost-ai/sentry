package spool

import (
	"reflect"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/producerhistory"
)

func TestSettlementWaitsForPendingRecordsAndPersistsItsRequest(t *testing.T) {
	dir, key := paths(t)
	s := newSpool(t, dir, key)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { s.Run(stop); close(done) }()
	for i := 0; i < 3; i++ {
		if _, err := s.Seal(s.NewCapture(), gapRecord()); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	<-done
	epoch := s.Epoch()
	state := contract.ProducerState{Target: "demo-web", Producer: "gw-1", Epochs: []contract.ProducerEpoch{{Target: "demo-web", Producer: "gw-1", Epoch: epoch}}}
	if err := s.MarkDelivered(3); err != nil {
		t.Fatal(err)
	}
	if r, err := s.PrepareSettlement(state); err != nil || r != nil {
		t.Fatalf("out-of-order ack passed pending rows: %+v %v", r, err)
	}
	s.MarkDelivered(1)
	req, err := s.PrepareSettlement(state)
	if err != nil || req.SettledThrough != 1 {
		t.Fatalf("prefix %+v %v", req, err)
	}
	s.MarkRejected(2, "rejected")
	s.Close()
	s = newSpool(t, dir, key)
	defer s.Close()
	again, err := s.PrepareSettlement(state)
	if err != nil || !reflect.DeepEqual(req, again) {
		t.Fatalf("restart changed request: %+v %v", again, err)
	}
	if err := s.ConfirmSettlement(*req, contract.SettlementReceipt{Format: contract.FormatSettlementReceipt, Epoch: epoch, ReplayFloor: 1, SettledAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	state.Epochs[0].ReplayFloor = 1
	next, err := s.PrepareSettlement(state)
	if err != nil || next.SettledThrough != 3 {
		t.Fatalf("terminal prefix %+v %v", next, err)
	}
	if err := s.RefineSettlement(*next, []producerhistory.Missing{{From: 2, To: 2}}); err != nil {
		t.Fatal(err)
	}
	refined, err := s.PrepareSettlement(state)
	if err != nil || len(refined.Absent) != 1 || refined.Absent[0].Reason != contract.AbsentRejected {
		t.Fatalf("loss %+v %v", refined, err)
	}
	rejected, err := s.RejectedWindow(0, 10)
	if err != nil || len(rejected) != 1 {
		t.Fatalf("settlement discarded rejected evidence: %v %v", rejected, err)
	}
	state.RestoreIncarnation = "restored"
	state.Epochs[0].ReplayFloor = 0
	restored, err := s.PrepareSettlement(state)
	if err != nil || restored.IdempotencyKey == refined.IdempotencyKey || len(restored.Absent) != 0 || restored.RestoreIncarnation != "restored" {
		t.Fatalf("restore %+v %v", restored, err)
	}
}
