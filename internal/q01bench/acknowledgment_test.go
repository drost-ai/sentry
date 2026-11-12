package q01bench

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

const maxAckBody = 1 << 20
const maxHTTPAckRecords = 1_000_000

type observedAck struct {
	At       time.Time
	Sequence uint64
}

// Only receipt IDs, sequence numbers and response-completion times are kept.
// No request/evidence bytes, credentials or bodies enter this observer.
type ackObserver struct {
	mu        sync.Mutex
	records   map[string]observedAck
	errors    uint64
	responses uint64
	bytes     uint64
}

func (a *ackObserver) record(path string, body []byte, at time.Time) {
	var receipts []contract.RecordReceipt
	switch path {
	case "/v1/producer/records":
		var r contract.RecordReceipt
		if json.Unmarshal(body, &r) != nil {
			a.fail()
			return
		}
		receipts = append(receipts, r)
	case "/v1/producer/record-batches":
		var r contract.ProducerBatchReceipt
		if json.Unmarshal(body, &r) != nil || r.Format != contract.FormatProducerBatchReceipt {
			a.fail()
			return
		}
		for _, item := range r.Results {
			if item.Status == contract.BatchCommitted || item.Status == contract.BatchDuplicate {
				if item.Receipt == nil {
					a.fail()
					return
				}
				receipts = append(receipts, *item.Receipt)
			}
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.responses++
	a.bytes += uint64(len(body))
	if a.records == nil {
		a.records = map[string]observedAck{}
	}
	for _, r := range receipts {
		if !contract.ValidEvidenceID(r.EvidenceID) || r.JournalSeq == 0 || at.IsZero() {
			a.errors++
			continue
		}
		prior, found := a.records[r.EvidenceID]
		if found {
			if prior.Sequence != r.JournalSeq {
				a.errors++
			}
			continue
		}
		if len(a.records) == maxHTTPAckRecords {
			a.errors++
			continue
		}
		a.records[r.EvidenceID] = observedAck{At: at, Sequence: r.JournalSeq}
	}
}
func (a *ackObserver) fail() { a.mu.Lock(); a.errors++; a.mu.Unlock() }
func (a *ackObserver) lookup(id string) (observedAck, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	v, ok := a.records[id]
	return v, ok
}
func (a *ackObserver) stats() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return map[string]any{"responses": a.responses, "receipt_bytes": a.bytes, "records": len(a.records), "errors": a.errors, "max_records": maxHTTPAckRecords}
}

type ackTransport struct {
	base     http.RoundTripper
	observer *ackObserver
}

func (t ackTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		return resp, err
	}
	if r.Method == http.MethodPost && resp.StatusCode >= 200 && resp.StatusCode < 300 && (r.URL.Path == "/v1/producer/records" || r.URL.Path == "/v1/producer/record-batches") {
		resp.Body = &ackBody{ReadCloser: resp.Body, observer: t.observer, path: r.URL.Path, now: time.Now}
	}
	return resp, nil
}

// Observe EOF as the producer client actually consumes the response. Do not
// eagerly read it, change errors/bytes, or claim an acknowledgment on headers.
type ackBody struct {
	io.ReadCloser
	observer *ackObserver
	path     string
	now      func() time.Time
	body     bytes.Buffer
	finished bool
	invalid  bool
}

func (b *ackBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if !b.finished {
		if b.body.Len()+n > maxAckBody {
			b.invalid = true
		} else if !b.invalid {
			b.body.Write(p[:n])
		}
		if err != nil {
			b.finished = true
			if err == io.EOF && !b.invalid {
				b.observer.record(b.path, b.body.Bytes(), b.now())
			} else {
				b.observer.fail()
			}
		}
	}
	return n, err
}
func (b *ackBody) Close() error {
	if !b.finished {
		b.finished = true
		b.observer.fail()
	}
	return b.ReadCloser.Close()
}

type ackTally struct {
	Offered  int                `json:"offered"`
	Matched  int                `json:"matched"`
	Missing  int                `json:"missing"`
	Invalid  int                `json:"nonmonotonic_or_mismatched"`
	First    time.Time          `json:"first_completion_observed_at,omitempty"`
	Last     time.Time          `json:"last_completion_observed_at,omitempty"`
	Complete bool               `json:"complete"`
	Latency  map[string]float64 `json:"latency_ms"`
}

func (b *bench) acknowledgmentStats(offers []offer, w window) map[string]any {
	out := map[string]any{"clock": "sensor/HTTP receipt consumed; escalation observed in committed journal; conservative completion bounds", "historical_event_clock": "stored transaction timestamp precedes durable commit"}
	complete := true
	escalations := map[string][]completion{}
	for _, c := range b.escalated {
		escalations[c.Key] = append(escalations[c.Key], c)
	}
	for _, kind := range []string{kindHTTP, kindSensor, kindEscalation} {
		t := ackTally{}
		var latency []float64
		for _, o := range offers {
			if o.Kind != kind || o.At.Before(w.Start) || !o.At.Before(w.End) {
				continue
			}
			t.Offered++
			observed, at := o.At, o.Ack
			if kind == kindHTTP {
				evidence := b.httpEv[o.Key]
				if evidence == nil || evidence.Final == nil || evidence.Final.Seq > w.DrainSeq {
					t.Missing++
					continue
				}
				f := evidence.Final
				ack, ok := b.acks.lookup(f.Key)
				if !ok {
					t.Missing++
					continue
				}
				if ack.Sequence != f.Seq {
					t.Invalid++
					continue
				}
				observed, at = f.Observed, ack.At
			} else if kind == kindEscalation {
				cs := escalations[o.Key]
				if len(cs) != 1 || cs[0].Seq > w.DrainSeq {
					t.Missing++
					continue
				}
				observed, at = cs[0].Observed, cs[0].VisibleAt
			} else if b.seenCount(o.Key) != 1 {
				t.Missing++
				continue
			}
			if at.IsZero() {
				t.Missing++
				continue
			}
			if at.Before(observed) {
				t.Invalid++
				continue
			}
			t.Matched++
			if t.First.IsZero() || at.Before(t.First) {
				t.First = at
			}
			if at.After(t.Last) {
				t.Last = at
			}
			latency = append(latency, float64(at.Sub(observed))/float64(time.Millisecond))
		}
		t.Latency = percentiles(latency)
		t.Complete = t.Offered == t.Matched && t.Missing == 0 && t.Invalid == 0
		out[kind] = t
		complete = complete && t.Complete
	}
	stats := b.acks.stats()
	out["http_observer"] = stats
	out["complete"] = complete && stats["errors"].(uint64) == 0
	return out
}
