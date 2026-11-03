package spool

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestSensorSettlementUsesDurableTerminalPrefix(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openSpool(t, dir, 0)
	if _, err := s.Commit([]*contract.SensorRecord{exec("shop", "one"), exec("shop", "two"), exec("shop", "three")}, nil); err != nil {
		t.Fatal(err)
	}
	state := contract.ProducerState{Target: "shop", Producer: "sns-node1", Epochs: []contract.ProducerEpoch{{Target: "shop", Producer: "sns-node1", Epoch: s.Epoch("shop")}}}
	s.MarkDelivered("shop", []uint64{3})
	if r, err := s.PrepareSettlement("shop", state); err != nil || r != nil {
		t.Fatalf("settled past pending records: %+v %v", r, err)
	}
	s.MarkDelivered("shop", []uint64{1})
	req, err := s.PrepareSettlement("shop", state)
	if err != nil || req.SettledThrough != 1 {
		t.Fatalf("prefix %+v %v", req, err)
	}
	s.Close()
	s = openSpool(t, dir, 0)
	defer s.Close()
	state.Epochs[0].ReplayFloor = 1 // accepted response lost before local confirmation
	again, err := s.PrepareSettlement("shop", state)
	if err != nil || !reflect.DeepEqual(req, again) {
		t.Fatalf("retry %+v %v", again, err)
	}
	if err = s.ConfirmSettlement("shop", *req, contract.SettlementReceipt{Format: contract.FormatSettlementReceipt, Epoch: req.Epoch, ReplayFloor: 1, SettledAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if r, err := s.PrepareSettlement("shop", state); err != nil || r != nil {
		t.Fatalf("pending sequence2 settled: %+v %v", r, err)
	}
	s.MarkRejected("shop", []uint64{2}, "permanent refusal")
	next, err := s.PrepareSettlement("shop", state)
	if err != nil || next.SettledThrough != 3 {
		t.Fatalf("terminal prefix %+v %v", next, err)
	}
	foreign := state
	foreign.Target = "blog"
	if _, err = s.PrepareSettlement("shop", foreign); err == nil {
		t.Fatal("accepted cross-target state")
	}
}
