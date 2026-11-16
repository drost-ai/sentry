package q01bench

import (
	"fmt"
	"time"
)

func withinOfferSpan(c genConfig, start, due time.Time) bool {
	return c.OfferSpanNS == 0 || due.Before(start.Add(time.Duration(c.OfferSpanNS)))
}

func finiteFinal(s genStats) error {
	if !s.Final || s.Fatal != "" || s.HistoryBroken || s.Failed != 0 || s.HTTPErrors != 0 {
		return fmt.Errorf("generator did not finish without loss: %+v", s)
	}
	if len(s.Seq) != producers || len(s.Terminal) != producers || len(s.Settled) != producers || len(s.PendingRecords) != producers || len(s.Backlog) != producers {
		return fmt.Errorf("incomplete final producer populations")
	}
	for p := range producers {
		if s.Seq[p] != s.Terminal[p] || s.Seq[p] != s.Settled[p] || s.PendingRecords[p] != 0 || s.Backlog[p] != 0 {
			return fmt.Errorf("producer%d did not commit and settle", p)
		}
	}
	return nil
}

// Check after the witness has completed; an I/O operation that starts on time
// but returns late must never turn a timed-out recovery into a success.
func finiteRecoveryWitness(deadline time.Time, witness func() error, clock func() time.Time) error {
	if err := witness(); err != nil {
		return err
	}
	if clock().After(deadline) {
		return fmt.Errorf("recovery witness was late")
	}
	return nil
}

// Explicit drained handoff, not a continuous load step. The generator bounds
// the high due cohort itself; delayed parent polling cannot extend its offers.
// Delivery/settlement recovery is separate from archive debt and steady SLOs.
func (b *bench) runFiniteOverload(dir string, cs caseSpec, observe func() error, out map[string]any) error {
	high := load{SensorPerSecond: 3060, HTTPPerSecond: 400, HTTPBytes: 4096, HTTPMode: modeExchange}
	out["scope"] = "drained handoff; finite above-reference input and quiet delivery recovery; not continuous-step or steady SLO acceptance"
	out["high_load"], out["high_due_span_ns"] = high, int64(30*time.Second)
	out["recovery_complete"], out["overload_proven"] = false, false
	out["events"] = []map[string]any{}
	gaps := b.env.Gateway.Spool.Stats().GapTotals
	epochs := make([]string, producers)
	for p := range producers {
		epochs[p] = b.gcfg.sourceEpoch(p)
	}
	out["epochs"] = epochs
	mark := func(stage string) error {
		point, err := b.maintenancePoint()
		if err != nil {
			return err
		}
		point.Phase = stage
		out["events"] = append(out["events"].([]map[string]any), map[string]any{"stage": stage, "at": time.Now().UTC(), "stats": freezeStallStats(b.stats()), "maintenance": point, "gateway_pending": b.env.Gateway.Spool.Stats().PendingRecords})
		return nil
	}
	poll := func(deadline time.Time) error {
		if time.Now().After(deadline) {
			return fmt.Errorf("finite-overload phase deadline exceeded")
		}
		if err := observe(); err != nil {
			return err
		}
		time.Sleep(min(b.accountingInterval(), max(0, time.Until(deadline))))
		return nil
	}
	stop := func(stage string, deadline time.Time) error {
		var called time.Time
		stopErr, observationErr := stopWithObservation(func() error {
			called = time.Now().UTC()
			return b.stopLoad(max(0, time.Until(deadline)))
		}, observe, b.accountingInterval())
		out[stage+"_stop_called_at"], out[stage+"_joined_at"] = called, time.Now().UTC()
		if stopErr != nil || observationErr != nil {
			return fmt.Errorf("%s stop=%v observation=%v", stage, stopErr, observationErr)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s exceeded its sixty-second boundary", stage)
		}
		if err := finiteFinal(b.stats()); err != nil {
			return err
		}
		for b.env.Gateway.Spool.Stats().PendingRecords != 0 {
			if err := poll(deadline); err != nil {
				return err
			}
		}
		if len(gapDelta(gaps, b.env.Gateway.Spool.Stats().GapTotals)) != 0 {
			return fmt.Errorf("%s declared capture gaps", stage)
		}
		return finiteRecoveryWitness(deadline, func() error { return mark(stage + "_settled") }, time.Now)
	}
	if err := mark("handoff_begin"); err != nil {
		return err
	}
	if err := stop("handoff", time.Now().Add(60*time.Second)); err != nil {
		return err
	}
	warmEvents := out["events"].([]map[string]any)
	out["warm_settled_at"] = warmEvents[len(warmEvents)-1]["at"]
	out["warm_final"] = freezeStallStats(b.stats())
	out["high_initial_prefix"] = append([]uint64(nil), b.gcfg.Start...)
	requested := time.Now()
	out["high_start_requested_at"] = requested.UTC()
	b.startLoadWithLoad(dir, cs, &high)
	out["high_ledger"] = b.ledgers[len(b.ledgers)-1]
	startDeadline := requested.Add(5 * time.Second)
	for {
		if time.Now().After(startDeadline) {
			return fmt.Errorf("high generator did not report start within5s")
		}
		if b.stats().ScheduleStartedUnixNS != 0 {
			break
		}
		if err := poll(startDeadline); err != nil {
			return err
		}
	}
	start := time.Unix(0, b.stats().ScheduleStartedUnixNS).UTC()
	out["high_start_acknowledged_at"] = time.Now().UTC()
	if start.Before(requested) || start.After(time.Now()) {
		return fmt.Errorf("invalid high generator origin")
	}
	end := start.Add(30 * time.Second)
	out["high_schedule_start"], out["high_schedule_end"] = start, end
	// Offered input ends with the high schedule; operator queries for recent
	// traffic read up to it during the quiet recovery.
	b.activeOperator.inputQuietFrom(end)
	if err := mark("high_started"); err != nil {
		return err
	}
	checkpoint := 1
	for time.Now().Before(end) {
		if checkpoint <= 2 && !time.Now().Before(start.Add(time.Duration(checkpoint)*10*time.Second)) {
			due := start.Add(time.Duration(checkpoint) * 10 * time.Second)
			if err := finiteRecoveryWitness(due.Add(2*time.Second), func() error { return mark(fmt.Sprintf("high_%ds", checkpoint*10)) }, time.Now); err != nil {
				return err
			}
			checkpoint++
		}
		if err := poll(end.Add(60 * time.Second)); err != nil {
			return err
		}
	}
	if checkpoint != 3 {
		return fmt.Errorf("missing high-phase backlog checkpoint")
	}
	if err := mark("high_due_cohort_ended"); err != nil {
		return err
	}
	if err := stop("high", end.Add(60*time.Second)); err != nil {
		return err
	}
	for p := range producers {
		if epochs[p] != b.gcfg.sourceEpoch(p) {
			return fmt.Errorf("producer epoch changed at handoff")
		}
	}
	out["high_final"], out["ledgers"] = freezeStallStats(b.stats()), append([]string(nil), b.ledgers...)
	out["recovery_complete"] = true
	return nil
}
