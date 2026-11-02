package q01bench

import (
	"sort"
	"time"
)

// Item kinds. An HTTP request and a sensor record are each one catalog
// record; an escalation is the platform's answer to a probe exec.
const (
	kindSensor     = "sensor"
	kindHTTP       = "http"
	kindEscalation = "escalation"
)

// offer is one item the generator offered: a sensor record (Key: its
// evidence ID), an HTTP request (Key: its Sentry-Request-Id) or the
// escalation a probe exec should raise (Key: the probe's observed time).
type offer struct {
	Kind   string
	Key    string    // "" when a request failed before the gateway named it
	At     time.Time // the record's observed time; the request's send time
	Failed bool      // refused by the platform or the gateway, or unanswered
}

// completion is one durable journal event of an item: Observed is the
// platform's observed time, Done when it became durable (escalated, for
// an escalation), Seq its journal sequence.
type completion struct {
	Kind     string
	Key      string
	Seq      uint64
	Observed time.Time
	Done     time.Time
}

// window is the measurement interval [Start, End) and its journal
// watermarks: events with StartSeq < Seq <= EndSeq were committed inside
// it, EndSeq < Seq <= DrainSeq during the bounded drain.
type window struct {
	Start, End                 time.Time
	StartSeq, EndSeq, DrainSeq uint64
}

func (w window) seconds() float64 { return w.End.Sub(w.Start).Seconds() }

// tally is the accounting of one kind over a window.
type tally struct {
	Offered           int `json:"offered"`
	OnTime            int `json:"completed_on_time"`
	Late              int `json:"completed_in_drain"`
	Missing           int `json:"missing"`
	Failed            int `json:"failed"`
	FailedButRecorded int `json:"failed_but_recorded"`
	Duplicates        int `json:"duplicate_events"`
	// Reused counts items offered inside the window whose key had only
	// events from before it: an identity offered twice (a harness fault),
	// neither lost nor completed.
	Reused int `json:"reused_key"`
	// Arrivals counts events committed inside the window, whenever their
	// items were offered (an item offered before Start can arrive inside).
	Arrivals int `json:"committed_in_window"`
	// LatencyMS holds Done - Observed of every item offered inside the
	// window that completed, on time or in the drain; missing items are
	// counted above, never silently left out.
	LatencyMS []float64 `json:"-"`
}

// account classifies every item offered inside the window by its
// completions: on time (committed by EndSeq), late (in the drain),
// missing (no event by DrainSeq), failed (refused or unanswered), and
// counts events seen more than once as duplicates.
func account(offers []offer, comps []completion, w window) map[string]*tally {
	out := map[string]*tally{}
	get := func(kind string) *tally {
		if out[kind] == nil {
			out[kind] = &tally{}
		}
		return out[kind]
	}
	byKey := map[string][]completion{}
	for _, c := range comps {
		if c.Seq <= w.StartSeq || c.Seq > w.DrainSeq {
			// Outside the window and its drain. Earlier events still count
			// against items offered inside the window (a key seen before
			// Start would be a duplicate or a stale reuse), so keep them.
			if c.Seq <= w.StartSeq {
				byKey[c.Kind+"\x00"+c.Key] = append(byKey[c.Kind+"\x00"+c.Key], c)
			}
			continue
		}
		byKey[c.Kind+"\x00"+c.Key] = append(byKey[c.Kind+"\x00"+c.Key], c)
		if c.Seq <= w.EndSeq {
			get(c.Kind).Arrivals++
		}
	}
	for _, cs := range byKey {
		sort.Slice(cs, func(i, j int) bool { return cs[i].Seq < cs[j].Seq })
	}
	for _, o := range offers {
		if o.At.Before(w.Start) || !o.At.Before(w.End) {
			continue
		}
		t := get(o.Kind)
		t.Offered++
		cs := byKey[o.Kind+"\x00"+o.Key]
		if o.Failed {
			t.Failed++
			if o.Key != "" && len(cs) > 0 {
				t.FailedButRecorded++
			}
			continue
		}
		if len(cs) > 1 {
			t.Duplicates += len(cs) - 1
		}
		// An event committed before the window cannot complete an item
		// offered inside it: the key was reused.
		stale := 0
		for len(cs) > 0 && cs[0].Seq <= w.StartSeq {
			cs, stale = cs[1:], stale+1
		}
		switch {
		case len(cs) == 0 && stale > 0:
			t.Reused++
		case len(cs) == 0:
			t.Missing++
		case cs[0].Seq <= w.EndSeq:
			t.OnTime++
			t.LatencyMS = append(t.LatencyMS, msBetween(cs[0].Observed, cs[0].Done))
		default:
			t.Late++
			t.LatencyMS = append(t.LatencyMS, msBetween(cs[0].Observed, cs[0].Done))
		}
	}
	return out
}

func msBetween(a, b time.Time) float64 { return float64(b.Sub(a).Microseconds()) / 1000 }

// percentiles summarizes a latency population (milliseconds).
func percentiles(v []float64) map[string]float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	q := func(f float64) float64 {
		if len(s) == 0 {
			return 0
		}
		return s[min(len(s)-1, int(f*float64(len(s))))]
	}
	out := map[string]float64{"p50": q(0.5), "p95": q(0.95), "p99": q(0.99)}
	if len(s) > 0 {
		out["max"] = s[len(s)-1]
	}
	return out
}

// eligibleBy counts the records retention may expire by t: every
// durable record observed at or before t - period. records are the
// journal's record events (sensor and observation), each one catalog
// record whatever its kind.
func eligibleBy(records []completion, period time.Duration, t time.Time) int {
	cut := t.Add(-period)
	n := 0
	for _, r := range records {
		if !r.Observed.After(cut) {
			n++
		}
	}
	return n
}

// retentionTally compares what retention completed in a window with
// what became eligible: the backlog at each end is the eligible records
// not yet expired and not excluded (held, claimed or deferred).
type retentionTally struct {
	Period            float64 `json:"period_s"`
	EligibleAtStart   int     `json:"eligible_at_start"`
	EligibleAtEnd     int     `json:"eligible_at_end"`
	BecameEligible    int     `json:"became_eligible_in_window"`
	RawExpired        uint64  `json:"raw_expired_in_window"`
	DerivedExpired    uint64  `json:"derived_expired_in_window"`
	ExcludedAtEnd     int     `json:"excluded_at_end"`
	BacklogAtStart    int     `json:"backlog_at_start"`
	BacklogAtEnd      int     `json:"backlog_at_end"`
	EligiblePerS      float64 `json:"became_eligible_per_s"`
	ExpiredPerS       float64 `json:"raw_expired_per_s"`
	Headroom          float64 `json:"expiry_headroom"` // expired / became eligible - 1
	FrontierAgeStartS float64 `json:"frontier_age_at_start_s"`
	FrontierAgeEndS   float64 `json:"frontier_age_at_end_s"`
}

// retentionSnap is retention's state at one instant: cumulative raw and
// derived expiries, excluded records, and the oldest observed time its
// raw cursors have not passed (zero: none recorded).
type retentionSnap struct {
	RawExpired, DerivedExpired uint64
	Excluded                   int
	Frontier                   time.Time
}

func retentionAccount(records []completion, period time.Duration, w window, a, b retentionSnap) retentionTally {
	r := retentionTally{Period: period.Seconds(), RawExpired: b.RawExpired - a.RawExpired, DerivedExpired: b.DerivedExpired - a.DerivedExpired, ExcludedAtEnd: b.Excluded}
	r.EligibleAtStart = eligibleBy(records, period, w.Start)
	r.EligibleAtEnd = eligibleBy(records, period, w.End)
	r.BecameEligible = r.EligibleAtEnd - r.EligibleAtStart
	r.BacklogAtStart = r.EligibleAtStart - int(a.RawExpired) - a.Excluded
	r.BacklogAtEnd = r.EligibleAtEnd - int(b.RawExpired) - b.Excluded
	if s := w.seconds(); s > 0 {
		r.EligiblePerS = float64(r.BecameEligible) / s
		r.ExpiredPerS = float64(r.RawExpired) / s
	}
	if r.BecameEligible > 0 {
		r.Headroom = float64(r.RawExpired)/float64(r.BecameEligible) - 1
	}
	age := func(f time.Time, at time.Time) float64 {
		if f.IsZero() {
			return 0
		}
		return max(0, at.Add(-period).Sub(f).Seconds())
	}
	r.FrontierAgeStartS, r.FrontierAgeEndS = age(a.Frontier, w.Start), age(b.Frontier, w.End)
	return r
}
