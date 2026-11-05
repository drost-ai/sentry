package q01bench

import (
	"context"
	"errors"
	"time"
)

// stopWithObservation joins the bounded producer shutdown while the journal
// observer keeps running. A read error is returned only after shutdown joins;
// it is never silently turned into a successful latency observation.
func stopWithObservation(stop func() error, observe func() error, interval time.Duration) (stopErr, observationErr error) {
	done := make(chan error, 1)
	go func() { done <- stop() }()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			return err, nil
		default:
		}
		if err := observe(); err != nil {
			return <-done, err
		}
		select {
		case err := <-done:
			return err, nil
		case <-tick.C:
		}
	}
}

func observeDrain(deadline time.Time, stableFor, interval time.Duration, observe func() error, head func() uint64) error {
	return drainWithClock(deadline, stableFor, interval, observe, head, time.Now, time.Sleep)
}

func drainWithClock(deadline time.Time, stableFor, interval time.Duration, observe func() error, head func() uint64, now func() time.Time, sleep func(time.Duration)) error {
	last, stableSince := head(), now()
	for now().Before(deadline) && now().Sub(stableSince) < stableFor {
		if err := observe(); err != nil {
			return err
		}
		if h := head(); h != last {
			last, stableSince = h, now()
		}
		wait := min(interval, deadline.Sub(now()), stableFor-now().Sub(stableSince))
		if wait > 0 {
			sleep(wait)
		}
	}
	return nil
}

// Reaching the deliberately configured drain boundary is reported separately
// from a failed observer. Earlier read timeouts still fail qualification.
func drainBoundaryReached(err error, boundary time.Time, limited bool) bool {
	return limited && !boundary.IsZero() && !time.Now().Before(boundary) && errors.Is(err, context.DeadlineExceeded)
}
