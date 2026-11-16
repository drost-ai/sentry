package q01bench

import (
	"fmt"
	"time"
)

const maxOfferScheduleLag = time.Second

// offerLagAllowance is how late a scheduled offer may be made: one second,
// except in the catalog crash (catalogCrashProfile), where the generator
// shares the qualification host's CPU and disk with PostgreSQL's crash
// recovery; the independent assessor still requires one second outside the
// outage.
var offerLagAllowance = maxOfferScheduleLag

// Base quotas partition the cumulative rational rate across producers. No
// integer truncation can turn configured765/s into760/s. Probes and heartbeats
// are extra records, never credited as missing base offers.
func sensorBaseQuota(rate, producer int, tick uint64) int {
	cumulative := func(n uint64) uint64 {
		total := n * uint64(rate) * uint64(batchInterval) / uint64(time.Second)
		return (total + uint64(producers-1-producer)) / uint64(producers)
	}
	return int(cumulative(tick+1) - cumulative(tick))
}

// Absolute due times retain every scheduled offer across a delayed wakeup.
// Bounded catch-up is explicit; an excessive delay fails the fixture instead
// of silently lowering input through time.Ticker's dropped ticks.
func awaitOffer(stop <-chan struct{}, due time.Time) (time.Time, bool, error) {
	if delay := time.Until(due); delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-stop:
			timer.Stop()
			return time.Time{}, false, nil
		case <-timer.C:
		}
	}
	select {
	case <-stop:
		return time.Time{}, false, nil
	default:
	}
	now := time.Now()
	if now.Sub(due) > offerLagAllowance {
		return now, false, fmt.Errorf("offered-load schedule lag %s exceeds %s", now.Sub(due), offerLagAllowance)
	}
	return now, true, nil
}
