package k8saudit

import (
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// StageWait is how long, in API server time, a request may stay at
// RequestReceived before its lifecycle is reported as missing stages. The
// API server answers ordinary requests within its request timeout (60 s by
// default) and long-running ones (watch, exec) emit ResponseStarted first.
const StageWait = 5 * time.Minute

// Tracker follows request lifecycles across audit lines: it recognizes
// transport repeats of a stage already seen (they are not new requests)
// and requests that stopped after RequestReceived. Its clock is the API
// server's own stage time, so a backfill read quickly is judged as it
// happened. It is bounded; it is not safe for concurrent use.
type Tracker struct {
	// MaxEntries bounds each table; the oldest entries are dropped first.
	MaxEntries int
	// TrackMissing is false when the audit policy omits the later stages,
	// so a request is never expected to complete in the log.
	TrackMissing bool
	// Wait is how long a request may stay at RequestReceived (default
	// StageWait); a delayed transport (CloudWatch) adds its delivery
	// window, since later stages can arrive that much later.
	Wait time.Duration

	seen      map[string]bool
	seenOrder []string
	open      map[string]time.Time // audit ID -> RequestReceived stage time
	openOrder []string
	latest    time.Time
	dropped   int // open requests dropped by the bound (outcome unknown)
}

// NewTracker returns a tracker with the default bounds.
func NewTracker(trackMissing bool) *Tracker {
	return &Tracker{MaxEntries: 65536, TrackMissing: trackMissing, seen: map[string]bool{}, open: map[string]time.Time{}}
}

// Seen reports whether a stage was already observed (a transport repeat),
// without recording it.
func (t *Tracker) Seen(a *contract.AuditEvent) bool { return t.seen[NativeID(a)] }

// Observe records one stage. It reports whether the stage was already seen
// (a transport repeat). A caller that seals records observes their stages
// only once they are committed, so a stage read again after a failed
// commit is not mistaken for a repeat.
func (t *Tracker) Observe(a *contract.AuditEvent) (repeat bool) {
	key := NativeID(a)
	if t.seen[key] {
		return true
	}
	t.seen[key] = true
	t.seenOrder = append(t.seenOrder, key)
	if len(t.seenOrder) > t.MaxEntries {
		delete(t.seen, t.seenOrder[0])
		t.seenOrder = t.seenOrder[1:]
	}
	if a.StageAt.After(t.latest) {
		t.latest = a.StageAt
	}
	if !t.TrackMissing {
		return false
	}
	if a.Stage == contract.AuditStageReceived {
		t.open[a.AuditID] = a.StageAt
		t.openOrder = append(t.openOrder, a.AuditID)
		if len(t.openOrder) > t.MaxEntries {
			if _, ok := t.open[t.openOrder[0]]; ok {
				delete(t.open, t.openOrder[0])
				t.dropped++
			}
			t.openOrder = t.openOrder[1:]
		}
	} else {
		delete(t.open, a.AuditID)
	}
	return false
}

// Missing removes and counts the requests that stayed at RequestReceived
// for longer than Wait of API server time, with the earliest and
// latest such reception; dropped counts open requests the bound discarded
// (their outcome is unknown).
func (t *Tracker) Missing() (n int, first, last time.Time, dropped int) {
	dropped, t.dropped = t.dropped, 0
	if !t.TrackMissing || t.latest.IsZero() {
		return 0, first, last, dropped
	}
	wait := t.Wait
	if wait <= 0 {
		wait = StageWait
	}
	cut := t.latest.Add(-wait)
	kept := t.openOrder[:0]
	for _, id := range t.openOrder {
		at, ok := t.open[id]
		if !ok {
			continue
		}
		if at.Before(cut) {
			delete(t.open, id)
			n++
			if first.IsZero() || at.Before(first) {
				first = at
			}
			if at.After(last) {
				last = at
			}
			continue
		}
		kept = append(kept, id)
	}
	t.openOrder = kept
	return n, first, last, dropped
}
