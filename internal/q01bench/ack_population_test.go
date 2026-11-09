package q01bench

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

type ackPopulationRow struct {
	Kind     string    `json:"kind"`
	Key      string    `json:"key"`
	Offered  time.Time `json:"offered_at"`
	Observed time.Time `json:"clock_observed_at"`
	At       time.Time `json:"completion_observed_at"`
	Sequence uint64    `json:"journal_sequence"`
	Failed   bool      `json:"offer_failed"`
	Matched  bool      `json:"matched"`
	Error    string    `json:"error,omitempty"`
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
			if ev == nil || ev.Final == nil || ev.Final.Seq > w.DrainSeq {
				row.Error = "missing_final_record"
				break
			}
			row.Observed, row.Sequence = ev.Final.Observed, ev.Final.Seq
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
			if b.seenID[o.Key] != 1 {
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
