package action_test

import (
	"context"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
	"github.com/jackc/pgx/v5"
)

func TestExecutorAckDoesNotPublishAbortedAttemptResults(t *testing.T) {
	w := newWorldWith(t, testenv.Options{Catalog: "postgresql"}, nil, nil)
	w.env.StopGateway()
	r, a := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()})
	if r.status != 201 {
		t.Fatalf("setup %d %s", r.status, r.body)
	}
	exec := w.env.Principals["gw-1-executor"]
	set, err := w.env.Platform.Actions.Dispatch(exec)
	if err != nil {
		t.Fatal(err)
	}
	probe := w.env.PG.FailCommitOnce(t, w.env.PlatformCfg.Catalog.PostgreSQL.Schema, "executor_status", []byte(exec.PrincipalID), nil)
	now := time.Now().UTC()
	out, err := w.env.Platform.Actions.Ack(exec, contract.ExecutorAck{Format: contract.FormatExecutorAck, Target: testenv.Target, SetRevision: set.SetRevision, AppliedAt: now, GatewayClock: now, Results: []contract.PolicyApplyResult{applied(a)}})
	probe.Wait(t)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Applied) != 1 || out.Applied[0] != a.ActionID {
		t.Fatalf("ack exposed aborted attempt results: %+v", out)
	}
}

func TestActionRetryReturnsTheCommittedDecision(t *testing.T) {
	w := newWorldWith(t, testenv.Options{Catalog: "postgresql"}, nil, nil)
	w.env.StopGateway()
	admin, err := w.env.Platform.Auth.Authenticate(w.env.AdminToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.env.Platform.Actions.StopNewActions(admin, testenv.Target, "retry fixture"); err != nil {
		t.Fatal(err)
	}
	table := pgx.Identifier{w.env.PlatformCfg.Catalog.PostgreSQL.Schema, "catalog_entries"}.Sanitize()
	probe := w.env.PG.FailCommitOnce(t, w.env.PlatformCfg.Catalog.PostgreSQL.Schema, "actions", nil, func(ctx context.Context, c *pgx.Conn) error {
		// Simulate the new state a retried transaction can see. This is the
		// fixture equivalent of an operator resuming the target between attempts.
		_, err := c.Exec(ctx, "DELETE FROM "+table+" WHERE bucket=$1 AND key=$2", "target_action_flags", []byte(testenv.Target))
		return err
	})
	r, a := w.attempt(t, attempt{token: w.tok("defender"), grant: w.g1, deny: denyPredicate()})
	probe.Wait(t)
	set := w.set(t)
	if len(set.Policies) != 1 {
		t.Fatalf("retry did not commit exactly one control: %+v", set)
	}
	stored, err := w.env.Platform.Actions.Get(w.env.Principals["defender"], set.Policies[0].ActionID)
	if err != nil || stored.State != contract.StateAuthorized {
		t.Fatalf("committed action: %+v %v", stored, err)
	}
	if r.status != 201 {
		t.Fatalf("response used the aborted decision rather than committed success: %d %s", r.status, r.body)
	}
	if a.State != contract.StateAuthorized || a.ActionID != stored.ActionID {
		t.Fatalf("committed decision %+v", a)
	}
}
