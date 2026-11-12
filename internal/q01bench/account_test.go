package q01bench

import (
	"sort"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/spool"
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
	Status int       // an HTTP response's status (0: none)
	Ack    time.Time // sensor producer response completion; zero when unavailable
}

// completion is one durable journal event of an item: Observed is the
// platform's observed time, Done its stored transaction timestamp (escalated, for
// an escalation), Seq its journal sequence. Done precedes physical commit;
// acceptance uses separately observed receipt completion as a conservative bound.
type completion struct {
	Kind      string
	Key       string
	Seq       uint64
	Observed  time.Time
	Done      time.Time
	VisibleAt time.Time // when the committed journal read returned; conservative upper bound
	// Completeness is an HTTP record's completeness status, from its
	// event ("" when the event does not carry it).
	Completeness string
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

// httpEvidence is the journal's evidence of one HTTP request, read from
// the request ID and stage its record events carry: the first event of
// each stage of its transaction record (Key: the record's evidence ID).
// Nothing here is looked up in the catalog, so retention expiring the
// records later does not remove it (KS-19 QR1-03).
type httpEvidence struct {
	Open, Final, Abandoned *completion
}

// firstBy returns the evidence committed by journal sequence seq that
// completes the request: its final record, else its abandoned one, else
// its open one (nil: none).
func (e *httpEvidence) firstBy(seq uint64) *completion {
	if e == nil {
		return nil
	}
	for _, c := range []*completion{e.Final, e.Abandoned, e.Open} {
		if c != nil && c.Seq <= seq {
			return c
		}
	}
	return nil
}

// gapDelta is the gap counts added between two readings of the spool's
// cumulative totals, by reason (reasons with none added left out).
func gapDelta(before, after map[string]spool.GapCount) map[string]spool.GapCount {
	out := map[string]spool.GapCount{}
	for reason, a := range after {
		b := before[reason]
		if d := (spool.GapCount{Requests: a.Requests - b.Requests, Forwarded: a.Forwarded - b.Forwarded, Rejected: a.Rejected - b.Rejected}); d != (spool.GapCount{}) {
			out[reason] = d
		}
	}
	return out
}

// spoolHold is a record of a request the gateway spool still held at the
// drain's end: sealed and not yet delivered, or refused by the platform
// (Rejected, with its Reason).
type spoolHold struct {
	Seq      uint64
	Rejected bool
	Reason   string
}

// httpOutcomes classifies every HTTP request offered inside the window
// into exactly one of: rejected (refused, errored, 5xx or never named by
// the gateway), final on time, final in the drain, abandoned only, open
// only, refused by the platform, pending in the gateway spool at the
// drain's end, or missing. FinalNotComplete (final records not marked
// complete: full capture is final and complete) and RecordedThenExpired
// are subsets of the recorded classes.
//
// Declared gaps are the spool's gap counts added from T0 to the drain's
// end, by reason. They name no request, and their scope (window and
// drain) is wider than the offers' (the window). Their populations stay
// apart: forwarded gaps are answered requests forwarded without durable
// capture, aggregate loss among answered requests; rejected gaps belong
// to rejected requests; abandoned in-flight captures have no known
// disposition; suppressed connection records count connections. None of
// them attributes a missing request, so Unexplained counts every missing
// answered request (pending and refused records are their own classes).
type httpOutcomes struct {
	Offered             int `json:"offered"`
	Answered            int `json:"answered"`
	Rejected            int `json:"rejected"`
	RejectedButRecorded int `json:"rejected_but_recorded"`
	FinalOnTime         int `json:"final_on_time"`
	FinalInDrain        int `json:"final_in_drain"`
	FinalNotComplete    int `json:"final_not_complete"`
	AbandonedOnly       int `json:"abandoned_only"`
	OpenOnly            int `json:"open_only"`
	RejectedByPlatform  int `json:"rejected_by_platform"`
	RecordedThenExpired int `json:"recorded_then_expired"`
	PendingAtDeadline   int `json:"pending_in_spool_at_deadline"`
	Missing             int `json:"missing"`
	Unexplained         int `json:"unexplained"`

	DeclaredGaps          map[string]spool.GapCount `json:"declared_gaps"`
	ForwardedGapRequests  int64                     `json:"declared_forwarded_gap_requests"`
	RejectedGapRequests   int64                     `json:"declared_rejected_gap_requests"`
	UnknownGapRequests    int64                     `json:"declared_gap_requests_of_unknown_disposition"`
	SuppressedConnections int64                     `json:"suppressed_connection_records"`
}

// unmatched names an HTTP request the journal does not show fully
// captured by the drain's end (the proof ledger's entries): its journal
// evidence and the spool's record of it, where there is one.
type unmatched struct {
	RequestID  string    `json:"request_id"`
	SentAt     time.Time `json:"sent_at"`
	Status     int       `json:"status"`
	Class      string    `json:"class"`
	Evidence   string    `json:"evidence_id,omitempty"`
	JournalSeq uint64    `json:"journal_sequence,omitempty"`
	SpoolSeq   uint64    `json:"spool_sequence,omitempty"`
	Reason     string    `json:"spool_reason,omitempty"`
}

// classifyHTTP classifies the HTTP offers inside w by their journal
// evidence up to w.DrainSeq. held names the requests the gateway spool
// still held at the drain's end; expired the requests whose recorded
// evidence retention had expired since; gaps the declared gap counts.
// It returns the requests of the unmatched classes (open only, abandoned
// only, refused, pending, missing), at most limit of each.
func classifyHTTP(offers []offer, ev map[string]*httpEvidence, w window, held map[string]spoolHold, expired map[string]bool, gaps map[string]spool.GapCount, limit int) (httpOutcomes, []unmatched) {
	out := httpOutcomes{DeclaredGaps: gaps}
	for reason, g := range gaps {
		if reason == spool.GapConnSuppressed {
			out.SuppressedConnections += g.Requests
			continue
		}
		out.ForwardedGapRequests += g.Forwarded
		out.RejectedGapRequests += g.Rejected
		out.UnknownGapRequests += g.Requests - g.Forwarded - g.Rejected
	}
	var ledger []unmatched
	listed := map[string]int{}
	note := func(o offer, class string, c *completion) {
		if listed[class] >= limit {
			return
		}
		listed[class]++
		u := unmatched{RequestID: o.Key, SentAt: o.At, Status: o.Status, Class: class}
		if c != nil {
			u.Evidence, u.JournalSeq = c.Key, c.Seq
		}
		if h, ok := held[o.Key]; ok {
			u.SpoolSeq, u.Reason = h.Seq, h.Reason
		}
		ledger = append(ledger, u)
	}
	within := func(c *completion) *completion {
		if c == nil || c.Seq > w.DrainSeq {
			return nil
		}
		return c
	}
	for _, o := range offers {
		if o.Kind != kindHTTP || o.At.Before(w.Start) || !o.At.Before(w.End) {
			continue
		}
		out.Offered++
		e := ev[o.Key]
		if e == nil {
			e = &httpEvidence{}
		}
		final, abandoned, open := within(e.Final), within(e.Abandoned), within(e.Open)
		if o.Failed {
			out.Rejected++
			if o.Key != "" && (final != nil || abandoned != nil || open != nil) {
				out.RejectedButRecorded++
			}
			continue
		}
		out.Answered++
		if (final != nil || abandoned != nil || open != nil) && expired[o.Key] {
			out.RecordedThenExpired++
		}
		if final != nil && final.Completeness != contract.CompletenessComplete {
			out.FinalNotComplete++
			note(o, "final_not_complete", final)
		}
		switch {
		case final != nil && final.Seq <= w.EndSeq:
			out.FinalOnTime++
		case final != nil:
			out.FinalInDrain++
		case abandoned != nil:
			out.AbandonedOnly++
			note(o, "abandoned_only", abandoned)
		case open != nil:
			out.OpenOnly++
			note(o, "open_only", open)
		case held[o.Key].Rejected:
			out.RejectedByPlatform++
			note(o, "rejected_by_platform", nil)
		case held[o.Key].Seq != 0:
			out.PendingAtDeadline++
			note(o, "pending_in_spool", nil)
		default:
			out.Missing++
			note(o, "missing", nil)
		}
	}
	out.Unexplained = out.Missing
	return out, ledger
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
func eligibleBy(records func(func(completion)), period time.Duration, t time.Time) int {
	cut := t.Add(-period)
	n := 0
	records(func(r completion) {
		if !r.Observed.After(cut) {
			n++
		}
	})
	return n
}

// retentionTally compares what retention completed in a window with
// what became eligible: the backlog at each end is the eligible records
// not yet expired and not intentionally held/claimed. Operational blockers
// remain in backlog; they cannot excuse missing capacity.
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

func retentionAccount(records func(func(completion)), period time.Duration, w window, a, b retentionSnap) retentionTally {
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
