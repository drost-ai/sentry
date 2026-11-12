package q01bench

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

type ackPopulationRow struct {
	FinalCompleteness   string    `json:"final_completeness,omitempty"`
	FirstUsableAt       time.Time `json:"first_usable_completion_observed_at,omitempty"`
	FirstUsableSequence uint64    `json:"first_usable_journal_sequence,omitempty"`
	Kind                string    `json:"kind"`
	Key                 string    `json:"key"`
	Offered             time.Time `json:"offered_at"`
	Observed            time.Time `json:"clock_observed_at"`
	At                  time.Time `json:"completion_observed_at"`
	Sequence            uint64    `json:"journal_sequence"`
	Failed              bool      `json:"offer_failed"`
	Matched             bool      `json:"matched"`
	Error               string    `json:"error,omitempty"`
}

func (b *bench) writeWarmHTTPAckPopulation(path string, offers []offer, end time.Time, drain uint64) error {
	var httpOffers []offer
	for _, offered := range offers {
		if offered.Kind == kindHTTP && offered.At.Before(end) {
			httpOffers = append(httpOffers, offered)
		}
	}
	return b.writeAckPopulation(path, httpOffers, window{End: end, DrainSeq: drain})
}

// Preserve the full measurement population, including missing/invalid/late
// results. A strict external assessor can reconstruct the common planned
// operator interval without allowing an overrun tail to change its percentiles.
// Only IDs, clocks and watermarks are exported; no bodies or credentials.
func (b *bench) writeAckPopulation(path string, offers []offer, w window) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(f)
	escalations := map[string][]completion{}
	for _, c := range b.escalated {
		escalations[c.Key] = append(escalations[c.Key], c)
	}
	sensors := map[string]completion{}
	b.eachSensor(func(c completion) {
		if !c.Observed.Before(w.Start) && c.Observed.Before(w.End) {
			sensors[c.Key] = c
		}
	})
	count := 0
	for _, o := range offers {
		if o.At.Before(w.Start) || !o.At.Before(w.End) {
			continue
		}
		count++
		if count > 4_000_000 {
			f.Close()
			return fmt.Errorf("acknowledgment population exceeds its declared four-million-row bound")
		}
		row := ackPopulationRow{Kind: o.Kind, Key: o.Key, Offered: o.At, Observed: o.At, At: o.Ack, Failed: o.Failed}
		switch o.Kind {
		case kindHTTP:
			ev := b.httpEv[o.Key]
			if ev != nil {
				for _, stage := range []*completion{ev.Open, ev.Final} {
					if stage == nil || stage.Seq > w.DrainSeq {
						continue
					}
					ack, ok := b.acks.lookup(stage.Key)
					if ok && ack.Sequence == stage.Seq && !ack.At.IsZero() && (row.FirstUsableAt.IsZero() || ack.At.Before(row.FirstUsableAt)) {
						row.FirstUsableAt, row.FirstUsableSequence = ack.At, ack.Sequence
					}
				}
			}
			if ev == nil || ev.Final == nil || ev.Final.Seq > w.DrainSeq {
				row.Error = "missing_final_record"
				break
			}
			row.Observed, row.Sequence = ev.Final.Observed, ev.Final.Seq
			row.FinalCompleteness = ev.Final.Completeness
			ack, ok := b.acks.lookup(ev.Final.Key)
			if !ok {
				row.Error = "missing_consumed_receipt"
				break
			}
			row.At = ack.At
			if ack.Sequence != ev.Final.Seq {
				row.Error = "receipt_sequence_mismatch"
			}
		case kindSensor:
			c, ok := sensors[o.Key]
			row.Sequence, row.Observed = c.Seq, c.Observed
			if !ok || c.Seq == 0 || c.Seq > w.DrainSeq || !c.Observed.Equal(o.At) || b.seenCount(o.Key) != 1 {
				row.Error = "missing_or_duplicate_sensor_record"
			}
		case kindEscalation:
			cs := escalations[o.Key]
			if len(cs) != 1 || cs[0].Seq > w.DrainSeq {
				row.Error = "missing_or_duplicate_escalation"
				break
			}
			row.Observed, row.At, row.Sequence = cs[0].Observed, cs[0].VisibleAt, cs[0].Seq
		default:
			row.Error = "unknown_offer_kind"
		}
		if row.Error == "" && (row.At.IsZero() || row.At.Before(row.Observed)) {
			row.Error = "missing_or_nonmonotonic_clock"
		}
		row.Matched = row.Error == ""
		if err := encoder.Encode(row); err != nil {
			f.Close()
			return err
		}
	}
	return f.Close()
}

// Only public identity metadata is exported, never producer tokens, endpoints,
// spool keys or the full generator configuration. This lets a separate assessor
// reconstruct every evidence ID from the complete producer sequence ledger.
func (b *bench) writeAckIdentityScope(path string) error {
	type source struct {
		Index    int    `json:"index"`
		Producer string `json:"producer"`
		Epoch    string `json:"epoch"`
	}
	scope := struct {
		Format       string   `json:"format"`
		Installation string   `json:"installation"`
		Target       string   `json:"target"`
		Sources      []source `json:"sources"`
	}{Format: "drost.sentry.q01-offer-identities.v1", Installation: b.gcfg.Installation, Target: b.gcfg.Target}
	if scope.Installation == "" || scope.Target == "" || len(b.gcfg.Outboxes) != producers {
		return fmt.Errorf("incomplete acknowledgment identity scope")
	}
	for i := 0; i < producers; i++ {
		epoch := b.gcfg.sourceEpoch(i)
		if epoch == "" {
			return fmt.Errorf("missing producer epoch")
		}
		scope.Sources = append(scope.Sources, source{i, producerName(i), epoch})
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(f).Encode(scope); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
