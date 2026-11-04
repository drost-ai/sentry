package q01bench

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// reportText is a case's readable summary (report.txt). summary.json
// holds everything it is drawn from.
func reportText(cs caseSpec, w window, tallies map[string]*tally, acc map[string]any, res map[string]any, sampled map[string]any) string {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	p("case %s: measured %s to %s (%.1f s), journal %d..%d, drain to %d (%.1f s)", cs.Name, w.Start.UTC().Format(time.RFC3339), w.End.UTC().Format(time.RFC3339),
		w.seconds(), w.StartSeq, w.EndSeq, w.DrainSeq, res["drain_seconds"])
	if e, ok := res["drain_error"]; ok {
		p("  drain: %v", e)
	}
	p("  items offered in the window (latencies below use historical transaction timestamps, not commit completion):")
	kinds := make([]string, 0, len(tallies))
	for k := range tallies {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		t := tallies[k]
		lat := percentiles(t.LatencyMS)
		p("    %-10s offered %7d (%6.1f/s)  on time %7d  in drain %5d  missing %4d  failed %4d  duplicate %d  reused %d  committed in window %7d (%6.1f/s)  p50/p95/p99 %.0f/%.0f/%.0f ms",
			k, t.Offered, float64(t.Offered)/w.seconds(), t.OnTime, t.Late, t.Missing, t.Failed, t.Duplicates, t.Reused, t.Arrivals, float64(t.Arrivals)/w.seconds(), lat["p50"], lat["p95"], lat["p99"])
	}
	if a, ok := acc["durable_acknowledgment"].(map[string]any); ok {
		p("  conservative completion bounds (%v), complete=%v", a["clock"], a["complete"])
		for _, kind := range []string{kindHTTP, kindSensor, kindEscalation} {
			if x, ok := a[kind].(ackTally); ok {
				p("    %s matched %d/%d, missing %d invalid %d; p50/p95/p99 %.1f/%.1f/%.1f ms", kind, x.Matched, x.Offered, x.Missing, x.Invalid, x.Latency["p50"], x.Latency["p95"], x.Latency["p99"])
			}
		}
	}
	if r, ok := acc["records"].(map[string]any); ok {
		p("  records (sensor and HTTP): offered %.1f/s, committed in window %.1f/s", r["offered_per_s"], r["committed_in_window_per_s"])
	}
	if h, ok := acc["http_outcomes"].(httpOutcomes); ok && h.Offered > 0 {
		p("  HTTP requests offered %d: answered %d (final on time %d, final in drain %d, of which not complete %d; abandoned only %d, open only %d, refused by the platform %d, pending in the spool %d, missing %d; %d of the recorded expired since), rejected %d (%d recorded); unexplained %d",
			h.Offered, h.Answered, h.FinalOnTime, h.FinalInDrain, h.FinalNotComplete, h.AbandonedOnly, h.OpenOnly, h.RejectedByPlatform, h.PendingAtDeadline, h.Missing, h.RecordedThenExpired, h.Rejected, h.RejectedButRecorded, h.Unexplained)
		p("  declared gaps from T0 to the drain's end (no request identity; wider than the window): forwarded uncaptured %d, rejected %d, unknown disposition %d; suppressed connection records %d",
			h.ForwardedGapRequests, h.RejectedGapRequests, h.UnknownGapRequests, h.SuppressedConnections)
	}
	if sp, ok := res["gateway_spool"].(map[string]any); ok && sp != nil {
		p("  gateway spool, %v samples at 1 Hz: max used %.1f of %.1f MB, %v samples at 90%% or more, max pending %v records, oldest pending at most %.1f s old",
			sp["samples"], byteCount(sp["max_used_bytes"])/1e6, byteCount(sp["max_bytes"])/1e6, sp["samples_at_90_percent_or_more"], sp["max_pending_records"], num(sp["max_oldest_pending_age_s"]))
	}
	if r, ok := acc["retention"].(retentionTally); ok {
		p("  retention (period %.0f s): became eligible %d (%.1f/s), raw expired %d (%.1f/s), derived %d; headroom %+.1f%%; backlog %d -> %d; excluded %d; frontier age %.0f -> %.0f s",
			r.Period, r.BecameEligible, r.EligiblePerS, r.RawExpired, r.ExpiredPerS, r.DerivedExpired, r.Headroom*100, r.BacklogAtStart, r.BacklogAtEnd, r.ExcludedAtEnd, r.FrontierAgeStartS, r.FrontierAgeEndS)
	}
	if bt, ok := acc["burst"].(map[string]any); ok {
		p("  burst transaction-stamp diagnostics: first %.0f ms after start; last %.0f ms after last response", bt["first_evidence_after_start_ms"], bt["last_durable_after_last_response_ms"])
		p("    actual acknowledgment bound after last response: %v ms; complete=%v", bt["last_acknowledgment_after_last_response_ms"], bt["acknowledgment_complete"])
	}
	if st, ok := res["store"].(map[string]any); ok {
		if value, ok := st["summed_successful_attempt_hold_share"]; ok {
			p("  three writers: cumulative successful-attempt hold / wall time %.1f%% (%v commits); not single-writer utilization", num(value)*100, st["commits"])
		} else {
			p("  writer: busy %.1f%% (%v commits)", num(st["writer_busy_share"])*100, st["commits"])
		}
	}
	if sampled != nil {
		n, _ := sampled["samples"].(int)
		p("  writer backend, %d samples at 20 Hz: no writer transaction %v, several matches (unclassified) %v, failed samples %v", n, sampled["no_writer_transaction"], sampled["multiple_matches_unclassified"], sampled["failed_samples"])
		if states, ok := sampled["writer_states"].(map[string]int); ok && n > 0 {
			type kv struct {
				k string
				v int
			}
			var all []kv
			for k, v := range states {
				all = append(all, kv{k, v})
			}
			sort.Slice(all, func(i, j int) bool { return all[i].v > all[j].v })
			for i, x := range all {
				if i == 10 {
					break
				}
				p("    %5.1f%%  %s", float64(x.v)/float64(n)*100, x.k)
			}
		}
	}
	if io, ok := res["postgresql_process_io"].(map[string]any); ok {
		p("  PostgreSQL processes: storage read %.1f MB/s, write %.1f MB/s; all reads incl. page cache %.1f MB/s", num(io["read_bytes_per_s"])/1e6, num(io["write_bytes_per_s"])/1e6, num(io["rchar_per_s"])/1e6)
	}
	if g, ok := res["go"].(map[string]any); ok {
		p("  Go: allocation %.0f MB/s, %v GC cycles, %.0f ms of pauses", num(g["alloc_bytes_per_s"])/1e6, g["gc_cycles"], num(g["gc_pause_ms"]))
	}
	return b.String()
}

// num reads a number from a result map; a missing value reads as zero.
func num(v any) float64 {
	f, _ := v.(float64)
	return f
}

// byteCount reads a byte count from a result map; a missing value reads as
// zero.
func byteCount(v any) float64 {
	n, _ := v.(int64)
	return float64(n)
}
