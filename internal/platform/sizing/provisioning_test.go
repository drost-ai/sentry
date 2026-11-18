package sizing

import (
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

func TestReferenceMixKeepsSealedProbePopulationSeparate(t *testing.T) {
	// Base population recovered from each of the five sealed generator
	// ledgers over 1800 seconds. The fresh e run has 586 additional exec
	// probes and 360 heartbeats in its independently matched receipts.
	const logFragments = 988200
	r := Report{Envelope: &Envelope{
		Seconds: 1800, HTTPArrivals: Rate{Total: 180000}, HTTPCompleted: 180000,
		SensorEvents:   &Rate{Total: 1377000, PeakPerSecond: 769},
		SensorLogBytes: &Rate{Total: logFragments * 900},
		SensorKinds: map[string]uint64{
			contract.SensorLogFragment: logFragments, contract.SensorSocket: 144000,
			contract.SensorProcessExit: 120600, contract.SensorProcessExec: 124200,
		},
	}}
	if got := referenceObservedMix(&r); got != "base_batch_shapes_consistent_eligibility_unestablished" {
		t.Fatalf("sealed base population contradicted its own batch shapes: %s", got)
	}
	r.Envelope.SensorKinds[contract.SensorProcessExec] += 586
	r.Envelope.SensorEvents.Total += 586
	if got := referenceObservedMix(&r); got != "additional_exec_records_unresolved" {
		t.Fatalf("aggregate exec extras were credited as base load: %s", got)
	}
}
