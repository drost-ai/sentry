package q01bench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	sensorspool "github.com/drost-ai/sentry/internal/sensor/spool"
)

func durableSenderFixture(t *testing.T) (sensorspool.Options, *sensorspool.Spool, []contract.SensorRecord) {
	t.Helper()
	root := t.TempDir()
	key := filepath.Join(root, "spool.key")
	if _, err := seal.GenerateKeyFile(key, "q01-sensor-outbox"); err != nil {
		t.Fatal(err)
	}
	opts := sensorspool.Options{Dir: filepath.Join(root, "outbox"), KeyFile: key, Installation: "fixture", Producers: map[string]string{"target": producerName(0)}, MaxBytes: 1 << 20}
	sp, err := sensorspool.Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	g := &gen{cfg: genConfig{Installation: "fixture", Target: "target"}}
	recs := g.batch(0, 3, time.Now().UTC(), false, false)
	ptrs := make([]*contract.SensorRecord, len(recs))
	for i := range recs {
		ptrs[i] = &recs[i]
	}
	if _, err := sp.Commit(ptrs, nil); err != nil {
		sp.Close()
		t.Fatal(err)
	}
	return opts, sp, recs
}

func sensorReceipts(recs []contract.SensorRecord, duplicate bool) contract.ProducerBatchReceipt {
	r := contract.ProducerBatchReceipt{Format: contract.FormatProducerBatchReceipt}
	for i, rec := range recs {
		status := contract.BatchCommitted
		if duplicate {
			status = contract.BatchDuplicate
		}
		id := rec.Identity.EvidenceID()
		r.Results = append(r.Results, contract.BatchResult{Index: i, Status: status, EvidenceID: id, Receipt: &contract.RecordReceipt{EvidenceID: id, JournalSeq: uint64(i + 1), LocalDurableAt: time.Now().UTC(), Duplicate: duplicate}})
	}
	return r
}

func TestDurableSensorSenderRetriesRefusalAndLostReceipt(t *testing.T) {
	_, sp, recs := durableSenderFixture(t)
	defer sp.Close()
	var first []byte
	attempts := 0
	s := &durableSensorSender{spool: sp, target: "target", minBackoff: time.Millisecond, maxBackoff: 2 * time.Millisecond}
	s.send = func(_ context.Context, body []byte) (contract.ProducerBatchReceipt, error) {
		attempts++
		if first == nil {
			first = append([]byte(nil), body...)
		} else if !bytes.Equal(first, body) {
			t.Fatal("retry changed identity, payload or batch")
		}
		if n := sp.Stats().Pending["target"]; n != 3 {
			t.Fatalf("unacknowledged records left outbox: %d", n)
		}
		if attempts == 1 {
			return contract.ProducerBatchReceipt{}, &apiclient.Error{Status: http.StatusServiceUnavailable, Body: contract.ErrorDetail{Code: contract.ErrUnavailable}}
		}
		if attempts == 2 {
			return contract.ProducerBatchReceipt{}, errors.New("injected response lost after commit")
		}
		return sensorReceipts(recs, true), nil
	}
	if err := s.drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if attempts != 3 || sp.Stats().Pending["target"] != 0 || sp.Stats().Delivered != 3 {
		t.Fatalf("delivery attempts%d stats%+v", attempts, sp.Stats())
	}
}

func TestDurableSensorSenderCancellationAndReopenPreservePayload(t *testing.T) {
	opts, sp, recs := durableSenderFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	var before []byte
	s := &durableSensorSender{spool: sp, target: "target", send: func(_ context.Context, body []byte) (contract.ProducerBatchReceipt, error) {
		before = append([]byte(nil), body...)
		cancel()
		return contract.ProducerBatchReceipt{}, errors.New("unknown outcome")
	}}
	if err := s.drain(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel %v", err)
	}
	if err := sp.Close(); err != nil {
		t.Fatal(err)
	}
	sp, err := sensorspool.Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	s = &durableSensorSender{spool: sp, target: "target", send: func(_ context.Context, body []byte) (contract.ProducerBatchReceipt, error) {
		if !bytes.Equal(before, body) {
			t.Fatal("restart changed pending data")
		}
		return sensorReceipts(recs, true), nil
	}}
	if err := s.drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if sp.Stats().Pending["target"] != 0 {
		t.Fatal("recovered outbox did not drain")
	}
}

func TestDurableSensorSenderRetainsMixedTransientResults(t *testing.T) {
	_, sp, recs := durableSenderFixture(t)
	defer sp.Close()
	attempts := 0
	s := &durableSensorSender{spool: sp, target: "target", minBackoff: time.Millisecond, maxBackoff: time.Millisecond}
	s.send = func(context.Context, []byte) (contract.ProducerBatchReceipt, error) {
		attempts++
		r := sensorReceipts(recs, attempts > 1)
		if attempts == 1 {
			r.Results[1].Status = contract.BatchRejected
			r.Results[1].Receipt = nil
			r.Results[1].Error = &contract.RecordError{Code: contract.ErrUnavailable}
		} else if sp.Stats().Pending["target"] != 3 {
			t.Fatal("partial batch created a local sequence hole")
		}
		return r, nil
	}
	if err := s.drain(t.Context()); err != nil || attempts != 2 {
		t.Fatalf("mixed delivery attempts%d %v", attempts, err)
	}
}

func TestDurableSensorSenderRejectsMalformedOrPermanentReceipts(t *testing.T) {
	for _, kind := range []string{"missing", "duplicate_index", "wrong_identity", "no_durable_time", "permanent_rejection"} {
		t.Run(kind, func(t *testing.T) {
			_, sp, recs := durableSenderFixture(t)
			defer sp.Close()
			attempts := 0
			s := &durableSensorSender{spool: sp, target: "target", send: func(context.Context, []byte) (contract.ProducerBatchReceipt, error) {
				attempts++
				r := sensorReceipts(recs, false)
				switch kind {
				case "missing":
					r.Results = r.Results[:2]
				case "duplicate_index":
					r.Results[1].Index = 0
				case "wrong_identity":
					r.Results[0].Receipt.EvidenceID = recs[1].Identity.EvidenceID()
				case "no_durable_time":
					r.Results[0].Receipt.LocalDurableAt = time.Time{}
				case "permanent_rejection":
					r.Results[1].Status = contract.BatchRejected
					r.Results[1].Receipt = nil
					r.Results[1].Error = &contract.RecordError{Code: contract.ErrInvalidRequest}
				}
				return r, nil
			}}
			if err := s.drain(t.Context()); err == nil {
				t.Fatal("invalid receipt accepted")
			}
			if attempts != 1 || sp.Stats().Pending["target"] != 3 || sp.Stats().Delivered != 0 {
				t.Fatalf("invalid receipt mutated outbox attempts%d stats%+v", attempts, sp.Stats())
			}
		})
	}
}

func TestDurableSensorSenderPayloadUsesActualSpoolEpoch(t *testing.T) {
	_, sp, recs := durableSenderFixture(t)
	defer sp.Close()
	s := &durableSensorSender{spool: sp, target: "target", send: func(_ context.Context, body []byte) (contract.ProducerBatchReceipt, error) {
		var b contract.SensorBatch
		if err := json.Unmarshal(body, &b); err != nil {
			return contract.ProducerBatchReceipt{}, err
		}
		if len(b.Records) != 3 || b.Records[0].Identity.Epoch != sp.Epoch("target") {
			return contract.ProducerBatchReceipt{}, fmt.Errorf("sender changed persisted epoch")
		}
		return sensorReceipts(recs, false), nil
	}}
	if err := s.drain(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestDurableSenderFaultHookRunsInsideActualRetryLoop(t *testing.T) {
	_, sp, recs := durableSenderFixture(t)
	defer sp.Close()
	paused := errors.New("explicit before-attempt pause boundary")
	hooks, sends := 0, 0
	s := &durableSensorSender{spool: sp, target: "target", minBackoff: time.Millisecond, maxBackoff: time.Millisecond, beforeAttempt: func(context.Context) error {
		hooks++
		if hooks == 3 {
			return paused
		}
		return nil
	}}
	s.send = func(context.Context, []byte) (contract.ProducerBatchReceipt, error) {
		sends++
		if sends == 1 {
			return contract.ProducerBatchReceipt{}, &apiclient.Error{Status: http.StatusServiceUnavailable, Body: contract.ErrorDetail{Code: contract.ErrUnavailable}}
		}
		return sensorReceipts(recs, false), nil
	}
	if err := s.drain(t.Context()); !errors.Is(err, paused) {
		t.Fatal("pause was bypassed inside retry loop", err)
	}
	if sends != 1 || sp.Stats().Pending["target"] != 3 || sp.Stats().Delivered != 0 {
		t.Fatal("pause forged terminal progress", sends, sp.Stats())
	}
}
