package q01bench

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	sensorspool "github.com/drost-ai/sentry/internal/sensor/spool"
)

// durableSensorSender is qualification tooling, backed by the production
// encrypted sensor spool. It never discards a record or invents a settlement.
// A mixed result retains the entire batch until every record has a valid
// durable receipt. Successful siblings then replay as duplicates.
type durableSensorSender struct {
	spool                  *sensorspool.Spool
	target                 string
	send                   func(context.Context, []byte) (contract.ProducerBatchReceipt, error)
	minBackoff, maxBackoff time.Duration
	onAttempt              func(deliveryAttempt)
	beforeAttempt          func(context.Context) error
}

type deliveryAttempt struct {
	At           time.Time
	First, Last  uint64
	Records      int
	Attempt      int
	Acknowledged bool
	Retryable    bool
	Error        string
}

func (s *durableSensorSender) drain(ctx context.Context) error {
	minimum, maximum := s.minBackoff, s.maxBackoff
	if minimum <= 0 {
		minimum = 200 * time.Millisecond
	}
	if maximum <= 0 {
		maximum = 10 * time.Second
	}
	if maximum < minimum {
		return fmt.Errorf("invalid sensor sender backoff bounds")
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.beforeAttempt != nil {
			if err := s.beforeAttempt(ctx); err != nil {
				return err
			}
		}
		pending, err := s.spool.PendingWindow(s.target, contract.MaxSensorBatchRecords, contract.MaxBatchBytes/2)
		if err != nil {
			return err
		}
		if len(pending) == 0 {
			return nil
		}
		raw := make([]json.RawMessage, len(pending))
		records := make([]contract.SensorRecord, len(pending))
		for i, p := range pending {
			if err := json.Unmarshal(p.Record, &records[i]); err != nil {
				return fmt.Errorf("outbox record%d: %w", p.Seq, err)
			}
			if err := records[i].Validate(); err != nil {
				return fmt.Errorf("outbox record%d: %w", p.Seq, err)
			}
			if records[i].Identity.Target != s.target || records[i].Identity.Epoch != s.spool.Epoch(s.target) || records[i].Identity.Sequence != p.Seq {
				return fmt.Errorf("outbox record%d has inconsistent identity", p.Seq)
			}
			raw[i] = p.Record
		}
		body, err := json.Marshal(struct {
			Format  string            `json:"format"`
			Records []json.RawMessage `json:"records"`
		}{contract.FormatSensorBatch, raw})
		if err != nil {
			return err
		}
		if len(body) > contract.MaxBatchBytes {
			return fmt.Errorf("outbox batch exceeds request byte bound")
		}
		backoff := minimum
		for attempt := 1; ; attempt++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			if s.beforeAttempt != nil {
				if err := s.beforeAttempt(ctx); err != nil {
					return err
				}
			}
			receipt, err := s.send(ctx, body)
			retry := false
			if err != nil {
				retry = apiclient.Retryable(err)
			} else {
				retry, err = validateSensorDelivery(records, receipt)
			}
			observation := deliveryAttempt{At: time.Now().UTC(), First: pending[0].Seq, Last: pending[len(pending)-1].Seq, Records: len(pending), Attempt: attempt, Retryable: retry}
			if err != nil {
				observation.Error = err.Error()
			}
			if err == nil {
				seqs := make([]uint64, len(pending))
				for i, p := range pending {
					seqs[i] = p.Seq
				}
				if err := s.spool.MarkDelivered(s.target, seqs); err != nil {
					return err
				}
				observation.Acknowledged = true
				if s.onAttempt != nil {
					s.onAttempt(observation)
				}
				break
			}
			if s.onAttempt != nil {
				s.onAttempt(observation)
			}
			if !retry {
				return err
			}
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			if backoff >= maximum/2 {
				backoff = maximum
			} else {
				backoff *= 2
			}
		}
	}
}

// Validate every result before retiring any member. Rejections, missing or
// malformed receipts cannot turn successful siblings into a skipped prefix.
func validateSensorDelivery(records []contract.SensorRecord, r contract.ProducerBatchReceipt) (bool, error) {
	if r.Format != contract.FormatProducerBatchReceipt || len(r.Results) != len(records) {
		return false, fmt.Errorf("sensor receipt membership differs from submitted batch")
	}
	seen := make([]bool, len(records))
	var rejection error
	retry := true
	for _, result := range r.Results {
		i := result.Index
		if i < 0 || i >= len(records) || seen[i] {
			return false, fmt.Errorf("invalid or duplicate sensor receipt index")
		}
		seen[i] = true
		id := records[i].Identity.EvidenceID()
		if result.EvidenceID != "" && result.EvidenceID != id {
			return false, fmt.Errorf("sensor result identity differs from submitted record")
		}
		switch result.Status {
		case contract.BatchCommitted, contract.BatchDuplicate:
			if result.Receipt == nil || result.Receipt.EvidenceID != id || result.Receipt.JournalSeq == 0 || result.Receipt.LocalDurableAt.IsZero() {
				return false, fmt.Errorf("sensor receipt does not prove durable submitted identity")
			}
		case contract.BatchRejected:
			if result.Error == nil {
				return false, fmt.Errorf("sensor rejection has no reason")
			}
			if rejection == nil {
				rejection = fmt.Errorf("sensor record rejected: %s", result.Error.Code)
			}
			if result.Error.Code != contract.ErrUnavailable && result.Error.Code != contract.ErrRateExceeded {
				retry = false
			}
		default:
			return false, fmt.Errorf("unknown sensor receipt status")
		}
	}
	if rejection != nil {
		return retry, rejection
	}
	return false, nil
}
