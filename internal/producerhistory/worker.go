package producerhistory

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
)

// Local callbacks persist changes transactionally in the owning spool.
// Prepare must derive its terminal prefix from allocated sequences and the
// actual durable outbox; a highest delivered sequence is not sufficient.
type Local struct {
	Epoch   func() string
	Prepare func(contract.ProducerState) (*contract.ProducerSettlement, error)
	Refine  func(contract.ProducerSettlement, []Missing) error
	Confirm func(contract.ProducerSettlement, contract.SettlementReceipt) error
	Rebase  func(contract.ProducerSettlement) error
}

// Worker is deliberately outside delivery. An unavailable settlement API
// never delays capture or local-durable acknowledgements.
type Worker struct {
	Client       func() *apiclient.Client
	Prefix       string
	Installation string
	Local        Local
	Log          *slog.Logger
	checked      time.Time
	supported    bool
}

func (w *Worker) Step(ctx context.Context) error {
	client := w.Client()
	if client == nil {
		return errors.New("settlement client unavailable")
	}
	if time.Since(w.checked) >= time.Minute {
		caps, err := client.Capabilities(ctx)
		if err != nil {
			return err
		}
		if w.Installation == "" || caps.Installation != w.Installation {
			return errors.New("settlement platform installation differs from the spool")
		}
		w.supported = false
		for _, c := range caps.Capabilities {
			if c.ID == "evidence.replay_settlement" && c.Status == contract.StatusImplemented {
				w.supported = true
			}
		}
		w.checked = time.Now()
	}
	if !w.supported {
		return nil
	}
	var remote contract.ProducerState
	if err := client.Do(ctx, "GET", w.Prefix+"/state", nil, &remote); err != nil {
		return err
	}
	req, err := w.Local.Prepare(remote)
	if errors.Is(err, ErrEpochUnregistered) {
		// Prepare checks target/producer scope before reporting an unknown epoch.
		var registered contract.ProducerEpoch
		return client.Do(ctx, "POST", w.Prefix+"/epochs", contract.ProducerEpochRequest{Epoch: w.Local.Epoch()}, &registered)
	}
	if err != nil || req == nil {
		return err
	}
	var receipt contract.SettlementReceipt
	err = client.Do(ctx, "POST", w.Prefix+"/settlements", req, &receipt)
	if err == nil {
		return w.Local.Confirm(*req, receipt)
	}
	var apiErr *apiclient.Error
	if !errors.As(err, &apiErr) {
		return err
	} // unknown outcome: preserve body and key
	switch apiErr.Body.Details["reason"] {
	case "settlement_incomplete":
		missing, e := DecodeMissing(apiErr.Body.Details)
		if e != nil {
			return e
		}
		return w.Local.Refine(*req, missing)
	case "settlement_receipt_unavailable":
		if req.Format != contract.FormatProducerSettlementV2 {
			return err
		}
		return w.Local.Rebase(*req)
	case "settlement_regression":
		return w.Local.Rebase(*req)
	}
	return err
}

func (w *Worker) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	lastLog := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		step, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := w.Step(step)
		cancel()
		if err != nil && ctx.Err() == nil && w.Log != nil && time.Since(lastLog) >= time.Minute {
			// No response body, source data or credentials in logs.
			w.Log.Warn("producer history settlement deferred", "code", string(apiclient.Code(err)))
			lastLog = time.Now()
		}
	}
}
