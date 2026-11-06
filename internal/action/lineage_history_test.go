package action_test

import (
	"errors"
	"github.com/drost-ai/sentry/internal/contract"
	"strings"
	"testing"
	"time"
)

func TestLeadReplacedExecutorLineageNeverBecomesCurrentAgain(t *testing.T) {
	w := newWorld(t, nil, nil)
	w.env.StopGateway()
	exec := w.env.Principals["gw-1-executor"]
	set, err := w.env.Platform.Actions.Dispatch(exec)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	first := contract.ExecutorInstance{Lineage: strings.TrimPrefix(contract.NewID("wk"), "wk_"), Counter: 1}
	ack := contract.ExecutorAck{Format: contract.FormatExecutorAckV2, Target: exec.Target, SetRevision: set.SetRevision, AppliedAt: now, GatewayClock: now, Instance: &first}
	if _, err := w.env.Platform.Actions.Ack(exec, ack); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		next := contract.ExecutorInstance{Lineage: strings.TrimPrefix(contract.NewID("wk"), "wk_"), Counter: 1}
		ack.Instance = &next
		if _, err := w.env.Platform.Actions.Ack(exec, ack); err != nil {
			t.Fatalf("replacement %d: %v", i, err)
		}
	}
	ack.Instance = &first
	_, err = w.env.Platform.Actions.Ack(exec, ack)
	var apiErr *contract.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != contract.ErrStaleRevision {
		t.Fatalf("replaced executor lineage accepted after ten replacements: %v", err)
	}
}
