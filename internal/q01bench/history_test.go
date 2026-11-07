package q01bench

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/producerhistory"
)

// acknowledgedPrefix never crosses an unacknowledged or rejected sequence.
// This fixture has one ordered sender per source; it never declares missing
// records absent to make a benchmark pass.
func acknowledgedPrefix(before uint64, recs []contract.SensorRecord, receipt contract.ProducerBatchReceipt) (uint64, error) {
	if len(receipt.Results) != len(recs) {
		return before, errors.New("receipt membership differs from submitted batch")
	}
	good := make([]bool, len(recs))
	seen := make([]bool, len(recs))
	for _, r := range receipt.Results {
		if r.Index < 0 || r.Index >= len(recs) || seen[r.Index] {
			return before, errors.New("invalid or repeated receipt index")
		}
		seen[r.Index] = true
		switch r.Status {
		case contract.BatchCommitted, contract.BatchDuplicate:
			id := recs[r.Index].Identity.EvidenceID()
			if r.Receipt == nil || r.Receipt.EvidenceID != id || (r.EvidenceID != "" && r.EvidenceID != id) || r.Receipt.JournalSeq == 0 || r.Receipt.LocalDurableAt.IsZero() {
				return before, errors.New("receipt is not durable evidence for its submitted record")
			}
			good[r.Index] = true
		case contract.BatchRejected:
		default:
			return before, errors.New("unknown receipt status")
		}
	}
	through := before
	for i, r := range recs {
		if r.Identity.Sequence <= through {
			continue
		}
		if r.Identity.Sequence != through+1 || !good[i] {
			break
		}
		through = r.Identity.Sequence
	}
	return through, nil
}

func (g *gen) maintainHistory(p int, deliveryDone <-chan struct{}) {
	var state producerhistory.State
	scope := producerhistory.Scope{Epoch: g.cfg.sourceEpoch(p), Target: g.cfg.Target, Producer: producerName(p)}
	worker := producerhistory.Worker{Client: func() *apiclient.Client { return apiclient.New(g.cfg.PlatformURL, g.cfg.Tokens[p], nil) }, Prefix: "/v1/sensor-producer", Installation: g.cfg.Installation,
		Local: producerhistory.Local{Epoch: func() string { return g.cfg.sourceEpoch(p) },
			Prepare: func(remote contract.ProducerState) (*contract.ProducerSettlement, error) {
				floor, err := producerhistory.Floor(remote, scope)
				if err != nil {
					return nil, err
				}
				g.settled[p].Store(floor)
				g.historyVerified[p].Store(true)
				return state.Prepare(remote, scope, g.terminal[p].Load())
			},
			Confirm: func(r contract.ProducerSettlement, v contract.SettlementReceipt) error {
				if err := state.Confirm(r, v); err != nil {
					g.historyBroken.Store(true)
					return err
				}
				g.settled[p].Store(v.ReplayFloor)
				return nil
			},
			Refine: func(contract.ProducerSettlement, []producerhistory.Missing) error {
				g.historyBroken.Store(true)
				return errors.New("platform reports missing acknowledged fixture records; no loss declaration is permitted")
			},
			Rebase: func(r contract.ProducerSettlement) error { return state.Rebase(r) },
		}}
	if sp := g.outboxes[p]; sp != nil {
		worker.Local.Prepare = func(remote contract.ProducerState) (*contract.ProducerSettlement, error) {
			floor, err := producerhistory.Floor(remote, scope)
			if err != nil {
				return nil, err
			}
			g.settled[p].Store(floor)
			g.historyVerified[p].Store(true)
			g.noteTerminal(p, floor)
			req, err := sp.PrepareSettlement(g.cfg.Target, remote)
			if err == nil && req != nil {
				if len(req.Absent) != 0 {
					g.historyBroken.Store(true)
					return nil, errors.New("fixture outbox attempted to declare absent records")
				}
				g.noteTerminal(p, req.SettledThrough)
			}
			return req, err
		}
		worker.Local.Confirm = func(req contract.ProducerSettlement, r contract.SettlementReceipt) error {
			if err := sp.ConfirmSettlement(g.cfg.Target, req, r); err != nil {
				g.historyBroken.Store(true)
				return err
			}
			g.settled[p].Store(r.ReplayFloor)
			return nil
		}
		worker.Local.Rebase = func(req contract.ProducerSettlement) error { return sp.RebaseSettlement(g.cfg.Target, req) }
	}
	step := func(ctx context.Context) {
		if err := worker.Step(ctx); err != nil {
			g.historyRetries.Add(1)
		}
	}
	parent := g.historyCtx
	if parent == nil {
		parent = context.Background()
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-deliveryDone:
			ctx, cancel := context.WithTimeout(parent, 10*time.Second)
			step(ctx) // learn the actual floor even when no new sensor record was sent
			for g.settled[p].Load() < g.seq[p].Load() && g.fatalMessage() == "" && !g.historyBroken.Load() && ctx.Err() == nil {
				before := g.settled[p].Load()
				step(ctx)
				if before == g.settled[p].Load() {
					time.Sleep(10 * time.Millisecond)
				}
			}
			cancel()
			if g.settled[p].Load() < g.terminal[p].Load() {
				g.historyBroken.Store(true)
			}
			return
		case <-tick.C:
			ctx, cancel := context.WithTimeout(parent, 3*time.Second)
			step(ctx)
			cancel()
		}
	}
}

func (g *gen) validateHistoryFinal() error {
	if message := g.fatalMessage(); message != "" {
		return fmt.Errorf("generator failed with pending evidence retained: %s", message)
	}
	if !g.cfg.History {
		return nil
	}
	if g.historyBroken.Load() {
		return errors.New("producer settlement failed its fixture invariants or drain")
	}
	for p := range producers {
		if !g.historyVerified[p].Load() {
			return fmt.Errorf("producer %d history was not verified", p)
		}
		if g.terminal[p].Load() != g.seq[p].Load() || g.settled[p].Load() < g.terminal[p].Load() {
			return fmt.Errorf("producer %d history did not settle its fully acknowledged prefix", p)
		}
	}
	return nil
}
