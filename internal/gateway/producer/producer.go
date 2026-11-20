// Package producer uploads sealed spool records to the platform through the
// producer API. Records go in sequence order; a record leaves the spool only
// after the platform returns a local-durable receipt. Retries are safe: the
// platform deduplicates identical content and rejects conflicting content.
package producer

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/spool"
	"github.com/drost-ai/sentry/internal/producerhistory"
)

// Stats are producer counters.
type Stats struct {
	Delivered      atomic.Int64
	Duplicates     atomic.Int64
	Rejected       atomic.Int64
	Retries        atomic.Int64
	LastDelivered  atomic.Uint64
	LastDurableLag atomic.Int64 // sealed -> local_durable, nanoseconds
	Connected      atomic.Bool
	// Batched delivery (E03).
	Batches         atomic.Int64
	MaxBatch        atomic.Int64
	InFlightUploads atomic.Int64
	WindowRecords   atomic.Int64
	Batched         atomic.Bool
}

// Producer delivers spool records.
type Producer struct {
	spool  *spool.Spool
	client *apiclient.Client
	log    *slog.Logger
	Stats  Stats
	// OnDelivered observes receipts (tests and metrics).
	OnDelivered func(rec *contract.ProducerRecord, receipt contract.RecordReceipt)
	// OnTrace receives each delivered record's timing (diagnostics).
	OnTrace func(Trace)
	// Config bounds batched delivery (E03).
	Config Config
	// Serial forces one-record-at-a-time delivery even when the platform
	// accepts batches (tests and comparisons).
	Serial bool
	// RequireTLSChannelBinding keeps enhanced captures in the spool
	// until a compatible platform is reachable.
	RequireTLSChannelBinding bool

	picked map[uint64]pickState
}

// Trace is the delivery timing of one record: identity, kind, sizes and
// timestamps only, never evidence content. Times from the record (observed,
// completed, sealed) and the producer (picked, delivered) are the gateway's
// clock; local_durable_at is the platform's.
type Trace struct {
	Sequence       uint64    `json:"sequence"`
	EvidenceID     string    `json:"evidence_id"`
	Kind           string    `json:"kind"`
	Stage          string    `json:"stage,omitempty"`
	ObservedAt     time.Time `json:"observed_at"`
	CompletedAt    time.Time `json:"completed_at"`
	SealedAt       time.Time `json:"sealed_at"`
	PickedAt       time.Time `json:"picked_at"`
	Blobs          int       `json:"blobs"`
	BlobBytes      int64     `json:"blob_bytes"`
	UploadMS       float64   `json:"upload_ms"`
	CommitMS       float64   `json:"commit_ms"`
	LocalDurableAt time.Time `json:"local_durable_at"`
	DeliveredAt    time.Time `json:"delivered_at"`
	Attempts       int       `json:"attempts"`
	Duplicate      bool      `json:"duplicate,omitempty"`
	// Batch is the number of records committed with this one (0: the
	// single-record route).
	Batch int `json:"batch,omitempty"`
}

type pickState struct {
	at       time.Time
	attempts int
}

// New creates a producer.
func New(sp *spool.Spool, client *apiclient.Client, log *slog.Logger) *Producer {
	return &Producer{spool: sp, client: client, log: log}
}

// Run delivers until ctx ends.
func (p *Producer) Run(ctx context.Context) {
	historyCtx, cancelHistory := context.WithCancel(ctx)
	historyDone := make(chan struct{})
	worker := &producerhistory.Worker{Client: func() *apiclient.Client { return p.client }, Prefix: "/v1/producer", Installation: p.spool.Installation(), Log: p.log,
		Local: producerhistory.Local{Epoch: p.spool.Epoch, Prepare: p.spool.PrepareSettlement, Refine: p.spool.RefineSettlement, Confirm: p.spool.ConfirmSettlement, Rebase: p.spool.RebaseSettlement}}
	go func() { defer close(historyDone); worker.Run(historyCtx) }()
	defer func() { cancelHistory(); <-historyDone }()

	backoff := 100 * time.Millisecond
	registered := false
	tlsChannelBinding := false
	var after uint64
	for ctx.Err() == nil {
		if !registered {
			// Records are producer-record v2. A platform that does not
			// accept v2 would reject them permanently, so they stay in the
			// spool until a platform that accepts them is reachable
			// (upgrade the platform before its gateways).
			caps, err := p.client.Capabilities(ctx)
			if err != nil || !contains(caps.SchemaFormats, contract.FormatProducerRecordV2) {
				p.Stats.Connected.Store(false)
				if err == nil {
					p.log.Error("platform does not accept producer-record v2; keeping records in the spool until the platform is upgraded")
				} else {
					p.log.Warn("platform capabilities unavailable; retrying", "error", errClass(err))
				}
				sleep(ctx, &backoff)
				continue
			}
			tlsChannelBinding = slices.ContainsFunc(caps.Capabilities, func(entry contract.CapabilityEntry) bool {
				return entry.ID == contract.CapTLSChannelBinding && entry.Status == contract.StatusImplemented
			})
			if p.RequireTLSChannelBinding && !tlsChannelBinding {
				p.Stats.Connected.Store(false)
				p.log.Warn("platform does not accept TLS channel binding; keeping records in the spool")
				sleep(ctx, &backoff)
				continue
			}
			if _, err := p.client.RegisterEpoch(ctx, p.spool.Epoch()); err != nil {
				p.Stats.Connected.Store(false)
				p.log.Warn("producer epoch registration failed; retrying", "error", errClass(err))
				sleep(ctx, &backoff)
				continue
			}
			registered = true
			if !p.Serial && contains(caps.SchemaFormats, contract.FormatProducerBatch) {
				// The platform accepts record batches (E03). A platform
				// that stops accepting them sends delivery back here.
				p.Stats.Batched.Store(true)
				if p.runBatched(ctx, tlsChannelBinding) {
					return
				}
				p.Stats.Batched.Store(false)
				p.Serial = true // stay serial for this run
				registered = false
				continue
			}
		}
		changed := p.spool.Changed()
		pending, err := p.spool.NextPending(after)
		if err != nil {
			p.log.Error("spool read failed", "error", err.Error())
			sleep(ctx, &backoff)
			continue
		}
		if pending == nil {
			after = 0
			select {
			case <-ctx.Done():
				return
			case <-changed:
			case <-time.After(2 * time.Second):
			}
			continue
		}
		if !tlsChannelBinding && recordHasTLSChannelBinding(&pending.Record) {
			p.Stats.Connected.Store(false)
			p.log.Warn("pending record requires TLS channel binding support; keeping it in the spool")
			registered = false
			sleep(ctx, &backoff)
			continue
		}
		err = p.deliver(ctx, pending)
		switch {
		case err == nil:
			backoff = 100 * time.Millisecond
			p.Stats.Connected.Store(true)
		case apiclient.Retryable(err):
			p.Stats.Connected.Store(false)
			p.Stats.Retries.Add(1)
			p.log.Warn("delivery failed; will retry", "sequence", pending.Seq, "error", errClass(err))
			sleep(ctx, &backoff)
		default:
			// Permanent refusal (for example identity_conflict): keep the
			// record visible in the spool and move on.
			p.Stats.Rejected.Add(1)
			p.log.Error("platform rejected record", "sequence", pending.Seq, "code", string(apiclient.Code(err)))
			p.spool.MarkRejected(pending.Seq, string(apiclient.Code(err)))
			delete(p.picked, pending.Seq)
			after = pending.Seq
		}
	}
}

func recordHasTLSChannelBinding(record *contract.ProducerRecord) bool {
	return record.HTTP != nil && record.HTTP.Connection.TLS != nil && record.HTTP.Connection.TLS.ChannelBinding != ""
}

func (p *Producer) deliver(ctx context.Context, pending *spool.Pending) error {
	rec := &pending.Record
	if p.picked == nil {
		p.picked = map[uint64]pickState{}
	}
	ps, ok := p.picked[pending.Seq]
	if !ok {
		ps.at = time.Now().UTC()
	}
	ps.attempts++
	p.picked[pending.Seq] = ps
	tr := Trace{Sequence: pending.Seq, EvidenceID: rec.Identity.EvidenceID(), Kind: rec.Kind, ObservedAt: rec.ObservedAt, CompletedAt: rec.CompletedAt,
		SealedAt: rec.SealedAt, PickedAt: ps.at, Attempts: ps.attempts}
	if rec.HTTP != nil {
		tr.Stage = rec.HTTP.Stage
	}
	upload := time.Now()
	for _, b := range rec.Blobs {
		tr.Blobs++
		tr.BlobBytes += b.Size
		body, size, err := pending.OpenPart(b.Part)
		if err != nil {
			return fmt.Errorf("open spool part: %w", err)
		}
		_, err = p.client.UploadBlob(ctx, rec.Identity.Epoch, rec.Identity.Sequence, b.Part, b.SHA256, size, body)
		body.Close()
		if err != nil {
			return err
		}
	}
	tr.UploadMS = msSince(upload)
	commit := time.Now()
	receipt, err := p.client.CommitRecord(ctx, rec)
	if err != nil {
		return err
	}
	tr.CommitMS = msSince(commit)
	if receipt.Duplicate {
		p.Stats.Duplicates.Add(1)
	}
	if err := p.spool.MarkDelivered(pending.Seq); err != nil {
		return err
	}
	delete(p.picked, pending.Seq)
	tr.LocalDurableAt, tr.DeliveredAt, tr.Duplicate = receipt.LocalDurableAt, time.Now().UTC(), receipt.Duplicate
	if p.OnTrace != nil {
		p.OnTrace(tr)
	}
	p.Stats.Delivered.Add(1)
	p.Stats.LastDelivered.Store(pending.Seq)
	p.Stats.LastDurableLag.Store(int64(receipt.LocalDurableAt.Sub(rec.SealedAt)))
	if p.OnDelivered != nil {
		p.OnDelivered(rec, receipt)
	}
	return nil
}

func msSince(t time.Time) float64 { return float64(time.Since(t).Microseconds()) / 1000 }

func sleep(ctx context.Context, backoff *time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(*backoff):
	}
	*backoff *= 2
	if *backoff > 5*time.Second {
		*backoff = 5 * time.Second
	}
}

func errClass(err error) string {
	if code := apiclient.Code(err); code != "" {
		return string(code)
	}
	return fmt.Sprintf("%T", err)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
