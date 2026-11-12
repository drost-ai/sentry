package q01bench

import (
	"fmt"
	"math"
	"strconv"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/spool"
)

// The accounting's regressions (H0): they run in the ordinary suite, with
// no catalog.

var t0 = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

func at(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }

// TestAccountCountsEveryOfferedItem: an item offered inside the window is
// on time, late, missing or failed, whether or not anything completed; an
// item offered outside it is not counted; events of earlier items count
// as arrivals only when committed inside.
func TestAccountCountsEveryOfferedItem(t *testing.T) {
	w := window{Start: at(0), End: at(10), StartSeq: 100, EndSeq: 200, DrainSeq: 250}
	offers := []offer{
		{Kind: kindSensor, Key: "before", At: at(-1)},   // offered before Start: not counted
		{Kind: kindSensor, Key: "ontime", At: at(1)},    // completes at seq 150
		{Kind: kindSensor, Key: "late", At: at(9)},      // completes in the drain
		{Kind: kindSensor, Key: "missing", At: at(9.5)}, // never completes
		{Kind: kindSensor, Key: "failed", At: at(2), Failed: true},
		{Kind: kindSensor, Key: "after", At: at(10)}, // offered at End: not counted
		{Kind: kindHTTP, Key: "rq_a", At: at(3)},
		{Kind: kindHTTP, Key: "", At: at(4), Failed: true}, // never named by the gateway
	}
	comps := []completion{
		{Kind: kindSensor, Key: "before", Seq: 101, Observed: at(-1), Done: at(0.2)}, // arrives inside
		{Kind: kindSensor, Key: "ontime", Seq: 150, Observed: at(1), Done: at(1.25)},
		{Kind: kindSensor, Key: "late", Seq: 220, Observed: at(9), Done: at(10.5)},
		{Kind: kindSensor, Key: "after", Seq: 230, Observed: at(10), Done: at(10.1)},
		{Kind: kindHTTP, Key: "rq_a", Seq: 160, Observed: at(3), Done: at(3.1)},
		{Kind: kindSensor, Key: "beyond", Seq: 260, Observed: at(9), Done: at(20)}, // after the drain
	}
	got := account(offers, comps, w)
	s := got[kindSensor]
	if s.Offered != 4 || s.OnTime != 1 || s.Late != 1 || s.Missing != 1 || s.Failed != 1 {
		t.Fatalf("sensor tally %+v", s)
	}
	if s.Arrivals != 2 { // "before" and "ontime"; "late" and "after" arrived in the drain
		t.Fatalf("sensor arrivals %d, want 2", s.Arrivals)
	}
	if len(s.LatencyMS) != 2 || s.LatencyMS[0] != 250 || s.LatencyMS[1] != 1500 {
		t.Fatalf("latencies %v: on time and late both belong to the population", s.LatencyMS)
	}
	h := got[kindHTTP]
	if h.Offered != 2 || h.OnTime != 1 || h.Failed != 1 || h.Missing != 0 || h.Arrivals != 1 {
		t.Fatalf("http tally %+v", h)
	}
}

// TestAccountCountsDuplicatesAndReuse: a second event of the same key is
// a duplicate; an event committed before the window cannot complete an
// item offered inside it.
func TestAccountCountsDuplicatesAndReuse(t *testing.T) {
	w := window{Start: at(0), End: at(10), StartSeq: 100, EndSeq: 200, DrainSeq: 250}
	offers := []offer{{Kind: kindSensor, Key: "dup", At: at(1)}, {Kind: kindSensor, Key: "reused", At: at(2)}}
	comps := []completion{
		{Kind: kindSensor, Key: "dup", Seq: 110, Observed: at(1), Done: at(1.1)},
		{Kind: kindSensor, Key: "dup", Seq: 120, Observed: at(1), Done: at(1.2)},
		{Kind: kindSensor, Key: "reused", Seq: 90, Observed: at(-5), Done: at(-5)},
	}
	s := account(offers, comps, w)[kindSensor]
	if s.Duplicates != 1 || s.OnTime != 1 || s.Reused != 1 || s.Missing != 0 {
		t.Fatalf("tally %+v: dup has one duplicate; reused had only an earlier event (a reused key, not lost)", s)
	}
}

// TestTotalRateCountsHTTP: the incoming rate retention must keep up with
// counts every record, HTTP included (QP-01: comparing expiries with
// sensor arrivals alone overstated the margin).
func TestTotalRateCountsHTTP(t *testing.T) {
	w := window{Start: at(0), End: at(100), StartSeq: 0, EndSeq: 1000, DrainSeq: 1000}
	var records []completion
	seq := uint64(0)
	add := func(kind string, n int, from float64) {
		for i := 0; i < n; i++ {
			seq++
			ts := at(from + float64(i)*99.9/float64(n))
			records = append(records, completion{Kind: kind, Key: kind + strconv.FormatUint(seq, 10), Seq: seq, Observed: ts, Done: ts})
		}
	}
	// 772 sensor and 101 HTTP records/s became eligible over the window,
	// as in the saved Linux mixed run; retention expired 776/s.
	add(kindSensor, 77200, -59.9)
	add(kindHTTP, 10100, -59.9)
	a := retentionSnap{}
	b := retentionSnap{RawExpired: 77600}
	r := retentionAccount(eachOf(records), 60*time.Second, w, a, b)
	if r.BecameEligible != 87300 {
		t.Fatalf("became eligible %d, want 87300 (sensor and HTTP)", r.BecameEligible)
	}
	if r.Headroom >= 0 {
		t.Fatalf("headroom %.3f: 776/s against 873/s is a shortfall, not equilibrium", r.Headroom)
	}
	if r.BacklogAtEnd != 87300-77600 {
		t.Fatalf("backlog at end %d", r.BacklogAtEnd)
	}
}

// TestRetentionBacklogAndFrontier: the backlog is eligible minus expired
// minus excluded at each instant; the frontier's age is how far its
// cursor lags the eligibility cut.
func TestRetentionBacklogAndFrontier(t *testing.T) {
	w := window{Start: at(100), End: at(200)}
	var records []completion
	for i := 0; i < 200; i++ {
		records = append(records, completion{Kind: kindSensor, Seq: uint64(i + 1), Observed: at(float64(i)), Done: at(float64(i))})
	}
	a := retentionSnap{RawExpired: 30, Excluded: 2, Frontier: at(30)}
	b := retentionSnap{RawExpired: 120, Excluded: 5, Frontier: at(120)}
	r := retentionAccount(eachOf(records), 60*time.Second, w, a, b)
	if r.EligibleAtStart != 41 || r.EligibleAtEnd != 141 || r.BecameEligible != 100 {
		t.Fatalf("eligible %d -> %d", r.EligibleAtStart, r.EligibleAtEnd)
	}
	if r.BacklogAtStart != 41-30-2 || r.BacklogAtEnd != 141-120-5 {
		t.Fatalf("backlog %d -> %d", r.BacklogAtStart, r.BacklogAtEnd)
	}
	if r.FrontierAgeStartS != 10 || r.FrontierAgeEndS != 20 {
		t.Fatalf("frontier age %.1f -> %.1f s", r.FrontierAgeStartS, r.FrontierAgeEndS)
	}
	if math.Abs(r.Headroom+0.1) > 1e-9 {
		t.Fatalf("headroom %.3f, want -0.1 (90 expired of 100 eligible)", r.Headroom)
	}
}

// TestClassifyHTTPOutcomes: every HTTP request offered inside the window
// lands in exactly one class by its journal evidence up to the drain's
// end; evidence retention expired since still counts as captured (the
// QR1-03 regression); a final record not marked complete is not full
// capture; and every missing answered request stays unexplained, named
// in the ledger, whatever gaps were declared (QR2-02).
func TestClassifyHTTPOutcomes(t *testing.T) {
	w := window{Start: at(0), End: at(10), StartSeq: 100, EndSeq: 200, DrainSeq: 250}
	c := func(id string, seq uint64) *completion {
		return &completion{Kind: kindHTTP, Key: id, Seq: seq, Observed: at(1), Done: at(1.1), Completeness: contract.CompletenessComplete}
	}
	partial := c("ev-drain", 220)
	partial.Completeness = contract.CompletenessIncomplete
	ev := map[string]*httpEvidence{
		"rq_final":    {Final: c("ev-final", 150)},
		"rq_drain":    {Open: c("ev-drain-open", 150), Final: partial},
		"rq_open":     {Open: c("ev-open", 160), Final: c("ev-open-final", 260)}, // final after the drain
		"rq_abandon":  {Open: c("ev-ab-open", 160), Abandoned: c("ev-ab", 180)},
		"rq_rejected": {Final: c("ev-rej", 170)},
		"rq_before":   {Final: c("ev-before", 90)},
	}
	offers := []offer{
		{Kind: kindHTTP, Key: "rq_before", At: at(-1)},
		{Kind: kindHTTP, Key: "rq_final", At: at(1), Status: 200},
		{Kind: kindHTTP, Key: "rq_drain", At: at(2), Status: 200},
		{Kind: kindHTTP, Key: "rq_open", At: at(3), Status: 200},
		{Kind: kindHTTP, Key: "rq_abandon", At: at(4), Status: 200},
		{Kind: kindHTTP, Key: "rq_pending", At: at(5), Status: 200},
		{Kind: kindHTTP, Key: "rq_refused", At: at(5.5), Status: 200},
		{Kind: kindHTTP, Key: "rq_lost1", At: at(6), Status: 200},
		{Kind: kindHTTP, Key: "rq_lost2", At: at(7), Status: 200},
		{Kind: kindHTTP, Key: "rq_rejected", At: at(8), Status: 502, Failed: true},
		{Kind: kindHTTP, Key: "", At: at(9), Failed: true},
		{Kind: kindSensor, Key: "s", At: at(5)},
	}
	gaps := map[string]spool.GapCount{spool.GapWriteErr: {Requests: 1, Forwarded: 1}, spool.GapCapacity: {Requests: 2, Rejected: 2},
		spool.GapAbandoned: {Requests: 1}, spool.GapConnSuppressed: {Requests: 5, Rejected: 5}}
	held := map[string]spoolHold{"rq_pending": {Seq: 7}, "rq_refused": {Seq: 8, Rejected: true, Reason: "schema_violation"}, "rq_open": {Seq: 9}}
	got, ledger := classifyHTTP(offers, ev, w, held, map[string]bool{"rq_final": true}, gaps, 1)
	// Declared gaps never explain a missing request: the forwarded one is
	// aggregate, the rejected ones belong to rejected requests, and the
	// suppressed connection records are no requests at all (QR2-02).
	want := httpOutcomes{Offered: 10, Answered: 8, Rejected: 2, RejectedButRecorded: 1, FinalOnTime: 1, FinalInDrain: 1, FinalNotComplete: 1, AbandonedOnly: 1, OpenOnly: 1,
		RejectedByPlatform: 1, RecordedThenExpired: 1, PendingAtDeadline: 1, Missing: 2, Unexplained: 2,
		DeclaredGaps: gaps, ForwardedGapRequests: 1, RejectedGapRequests: 2, UnknownGapRequests: 1, SuppressedConnections: 5}
	if got.DeclaredGaps == nil || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("outcomes\n got %+v\nwant %+v", got, want)
	}
	classes := map[string]string{}
	for _, u := range ledger {
		classes[u.Class] += fmt.Sprintf("%s/%s/%d/%d/%s", u.RequestID, u.Evidence, u.JournalSeq, u.SpoolSeq, u.Reason)
	}
	if len(ledger) != 6 || classes["missing"] != "rq_lost1//0/0/" || classes["open_only"] != "rq_open/ev-open/160/9/" || classes["abandoned_only"] != "rq_abandon/ev-ab/180/0/" ||
		classes["pending_in_spool"] != "rq_pending//0/7/" || classes["rejected_by_platform"] != "rq_refused//0/8/schema_violation" || classes["final_not_complete"] != "rq_drain/ev-drain/220/0/" {
		t.Fatalf("ledger (one of each class) %+v", classes)
	}
}
