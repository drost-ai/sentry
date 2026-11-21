package producer

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/spool"
)

// Batched delivery (E03 SC-05, docs/e03-custody-contract.md section 4.3).
//
// One coordinator goroutine owns a window of pending spool records. It
// uploads their blobs concurrently (bounded by count and bytes, each body
// streamed from its sealed spool file), and commits records whose blobs are
// staged in batches, one commit request in flight at a time. A batch takes
// records in sequence order, but a record waits for an earlier record of
// the same transaction (open, then segments, then final), so a large upload
// delays only its own transaction's later records. A record leaves the
// spool only after the platform's per-record result says committed or
// duplicate; a transport error is an unknown outcome and the batch is sent
// again (the platform deduplicates by identity and content).

// Config bounds batched delivery. Zero values take the defaults.
type Config struct {
	MaxInFlightUploads int
	MaxInFlightBytes   int64
	MaxBatchRecords    int
	MaxBatchWait       time.Duration
	MaxWindowRecords   int
}

func (c Config) withDefaults() Config {
	if c.MaxInFlightUploads <= 0 {
		c.MaxInFlightUploads = 8
	}
	if c.MaxInFlightBytes <= 0 {
		c.MaxInFlightBytes = 32 << 20
	}
	if c.MaxBatchRecords <= 0 || c.MaxBatchRecords > contract.MaxBatchRecords {
		c.MaxBatchRecords = contract.MaxBatchRecords
	}
	if c.MaxWindowRecords <= 0 {
		c.MaxWindowRecords = 1024
	}
	return c
}

// maxBatchJSON leaves room for the batch envelope under MaxBatchBytes.
const maxBatchJSON = contract.MaxBatchBytes - 4096

type entry struct {
	p         *spool.Pending
	group     string // transaction key; "" for records without one
	bytes     int64
	uploaded  bool
	uploading bool
	inBatch   bool
	notBefore time.Time
	attempts  int
	pickedAt  time.Time
	uploadMS  float64
	json      []byte
	// inline records carry their bodies in the batch (each at most
	// contract.MaxInlineBlobBytes) instead of uploading them first.
	inline bool
	blobs  []contract.InlineBlob
}

type uploadResult struct {
	e   *entry
	err error
	ms  float64
}

type commitResult struct {
	batch   []*entry
	receipt contract.ProducerBatchReceipt
	err     error
	ms      float64
}

// groupKey is the transaction a record belongs to: its request ID (HTTP
// records and stream segments) on its target.
func groupKey(rec *contract.ProducerRecord) string {
	switch {
	case rec.Segment != nil && rec.Segment.RequestID != "":
		return rec.Segment.RequestID
	case rec.HTTP != nil && rec.HTTP.RequestID != "":
		return rec.HTTP.RequestID
	}
	return ""
}

// retryableRejection reports per-record rejections that a retry can cure:
// an unregistered epoch (re-register) or a blob the platform no longer has
// staged (upload again).
func retryableRejection(e *contract.RecordError) (reregister, restage bool) {
	if e == nil || e.Code != contract.ErrConflict {
		return false, false
	}
	switch e.Details["reason"] {
	case "epoch_unregistered":
		return true, false
	case "blob_not_staged":
		return false, true
	}
	return false, false
}

// runBatched delivers until ctx ends or the platform stops supporting
// batches (it returns false then, and the caller falls back to serial
// delivery).
func (p *Producer) runBatched(ctx context.Context, tlsChannelBinding bool) bool {
	cfg := p.Config.withDefaults()
	batchLimit := cfg.MaxBatchRecords
	// Retiring delivered records (a spool transaction and the removal of
	// their part files) runs beside the delivery loop, so the next batch
	// is not held behind it. A record is retired only after its durable
	// receipt; one not yet retired when the gateway stops is sent again
	// and answered duplicate.
	retire := make(chan []uint64, 64)
	retired := make(chan struct{})
	go func() {
		defer close(retired)
		for seqs := range retire {
			if err := p.spool.MarkDeliveredMany(seqs); err != nil {
				p.log.Error("spool update after delivery failed", "error", err.Error())
			}
		}
	}()
	defer func() { close(retire); <-retired }()
	var (
		window     []*entry
		bySeq      = map[uint64]*entry{}
		lastSeq    uint64
		inflight   int
		inBytes    int64
		committing bool
		uploads    = make(chan uploadResult, cfg.MaxInFlightUploads)
		commits    = make(chan commitResult, 1)
		backoff    = 100 * time.Millisecond
		pauseUntil time.Time
	)
	remove := func(seqs map[uint64]bool) {
		kept := window[:0]
		for _, e := range window {
			if seqs[e.p.Seq] {
				delete(bySeq, e.p.Seq)
				continue
			}
			kept = append(kept, e)
		}
		window = kept
	}
	incompatible := errors.New("pending record requires TLS channel binding support")
	refill := func() error {
		if len(window) >= cfg.MaxWindowRecords {
			return nil
		}
		pending, err := p.spool.PendingWindow(lastSeq, cfg.MaxWindowRecords-len(window))
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		for _, pd := range pending {
			if !tlsChannelBinding && recordHasTLSChannelBinding(&pd.Record) {
				return incompatible
			}
			lastSeq = pd.Seq
			if bySeq[pd.Seq] != nil {
				continue
			}
			e := &entry{p: pd, group: groupKey(&pd.Record), pickedAt: now, inline: true}
			for _, b := range pd.Record.Blobs {
				e.bytes += b.Size
				if b.Size > contract.MaxInlineBlobBytes {
					e.inline = false
				}
			}
			e.uploaded = len(pd.Record.Blobs) == 0 || e.inline
			window = append(window, e)
			bySeq[pd.Seq] = e
		}
		return nil
	}
	startUploads := func(now time.Time) {
		for _, e := range window {
			if inflight >= cfg.MaxInFlightUploads {
				return
			}
			if e.uploaded || e.uploading || now.Before(e.notBefore) {
				continue
			}
			if inflight > 0 && inBytes+e.bytes > cfg.MaxInFlightBytes {
				return
			}
			e.uploading = true
			inflight++
			inBytes += e.bytes
			go func(e *entry) {
				start := time.Now()
				err := p.uploadBlobs(ctx, e.p)
				uploads <- uploadResult{e: e, err: err, ms: msSince(start)}
			}(e)
		}
	}
	startCommit := func(now time.Time) {
		if committing || now.Before(pauseUntil) {
			return
		}
		blocked := map[string]bool{}
		var batch []*entry
		size := 0
		for _, e := range window {
			ready := e.uploaded && !e.inBatch && !now.Before(e.notBefore)
			if !ready || (e.group != "" && blocked[e.group]) {
				if e.group != "" {
					blocked[e.group] = true
				}
				continue
			}
			if e.json == nil {
				data, err := json.Marshal(&e.p.Record)
				if err != nil {
					continue
				}
				e.json = data
			}
			if e.inline && e.blobs == nil && len(e.p.Record.Blobs) > 0 {
				blobs, err := p.inlineBlobs(e.p)
				if err != nil {
					p.log.Error("spool part unreadable", "sequence", e.p.Seq, "error", err.Error())
					continue
				}
				e.blobs = blobs
			}
			cost := len(e.json) + 1
			for _, b := range e.blobs {
				cost += len(b.Data)*4/3 + 64
			}
			if len(batch) > 0 && size+cost > maxBatchJSON {
				break
			}
			batch = append(batch, e)
			size += cost
			if len(batch) == batchLimit {
				break
			}
		}
		if len(batch) == 0 {
			return
		}
		raw := make([]json.RawMessage, len(batch))
		var inline []contract.InlineBlob
		for i, e := range batch {
			e.inBatch = true
			raw[i] = e.json
			for _, b := range e.blobs {
				b.Record = i
				inline = append(inline, b)
			}
		}
		body, _ := json.Marshal(struct {
			Format  string                `json:"format"`
			Records []json.RawMessage     `json:"records"`
			Blobs   []contract.InlineBlob `json:"blobs,omitempty"`
		}{contract.FormatProducerBatch, raw, inline})
		committing = true
		go func() {
			start := time.Now()
			rec, err := p.client.CommitRecordBatch(ctx, body)
			commits <- commitResult{batch: batch, receipt: rec, err: err, ms: msSince(start)}
		}()
	}
	wait := func(now time.Time) <-chan time.Time {
		next := time.Now().Add(2 * time.Second)
		for _, e := range window {
			if e.notBefore.After(now) && e.notBefore.Before(next) {
				next = e.notBefore
			}
		}
		if pauseUntil.After(now) && pauseUntil.Before(next) {
			next = pauseUntil
		}
		return time.After(time.Until(next))
	}
	for {
		changed := p.spool.Changed()
		if err := refill(); err != nil {
			if errors.Is(err, incompatible) {
				for inflight > 0 {
					<-uploads
					inflight--
				}
				if committing {
					<-commits
				}
				// Return to capability discovery before attempting to
				// deliver the enhanced record. Pending commits are
				// safe to redeliver using their original bytes.
				return false
			}
			p.log.Error("spool read failed", "error", err.Error())
		}
		// Use the eligibility timestamp for the next wake too. Past retry
		// deadlines cannot wake this loop repeatedly, and ones that expire
		// during scheduling still get a wake.
		now := time.Now()
		startUploads(now)
		startCommit(now)
		p.Stats.InFlightUploads.Store(int64(inflight))
		p.Stats.WindowRecords.Store(int64(len(window)))
		select {
		case <-ctx.Done():
			// Wait for in-flight work so no goroutine outlives the run.
			for inflight > 0 {
				<-uploads
				inflight--
			}
			if committing {
				<-commits
			}
			return true
		case r := <-uploads:
			inflight--
			inBytes -= r.e.bytes
			r.e.uploading = false
			r.e.uploadMS += r.ms
			if r.err == nil {
				r.e.uploaded = true
				continue
			}
			if apiclient.Retryable(r.err) {
				p.Stats.Retries.Add(1)
				r.e.attempts++
				r.e.notBefore = time.Now().Add(retryDelay(r.e.attempts))
				p.Stats.Connected.Store(false)
				p.log.Warn("blob upload failed; will retry", "sequence", r.e.p.Seq, "error", errClass(r.err))
				continue
			}
			p.reject(r.e.p, string(apiclient.Code(r.err)))
			remove(map[uint64]bool{r.e.p.Seq: true})
		case c := <-commits:
			committing = false
			for _, e := range c.batch {
				e.inBatch = false
			}
			if c.err != nil {
				if apiclient.JournalCapacity(c.err) {
					batchLimit = max(1, len(c.batch)/2)
				}
				if apiclient.Code(c.err) == contract.ErrCapabilityUnavailable || (!apiclient.Retryable(c.err) && apiclient.Code(c.err) == contract.ErrNotFound) {
					p.log.Warn("platform no longer accepts record batches; delivering one record at a time")
					for inflight > 0 {
						<-uploads
						inflight--
					}
					return false
				}
				// Unknown outcome: every record of the batch stays and is
				// sent again.
				p.Stats.Retries.Add(1)
				p.Stats.Connected.Store(false)
				pauseUntil = time.Now().Add(backoff)
				backoff = min(backoff*2, 5*time.Second)
				p.log.Warn("batch commit failed; will retry", "records", len(c.batch), "error", errClass(c.err))
				continue
			}
			backoff = 100 * time.Millisecond
			batchLimit = min(cfg.MaxBatchRecords, batchLimit+1)
			p.Stats.Connected.Store(true)
			p.Stats.Batches.Add(1)
			if n := int64(len(c.batch)); n > p.Stats.MaxBatch.Load() {
				p.Stats.MaxBatch.Store(n)
			}
			done := map[uint64]bool{}
			var delivered []uint64
			var traces []Trace
			for i, e := range c.batch {
				if i >= len(c.receipt.Results) {
					break // the platform answered fewer results; the rest stay
				}
				res := c.receipt.Results[i]
				switch res.Status {
				case contract.BatchCommitted, contract.BatchDuplicate:
					delivered = append(delivered, e.p.Seq)
					done[e.p.Seq] = true
					if res.Status == contract.BatchDuplicate {
						p.Stats.Duplicates.Add(1)
					}
					if res.Receipt != nil {
						traces = append(traces, p.batchTrace(e, *res.Receipt, c.ms, len(c.batch)))
					}
				default:
					reregister, restage := retryableRejection(res.Error)
					switch {
					case reregister:
						if _, err := p.client.RegisterEpoch(ctx, p.spool.Epoch()); err != nil {
							p.log.Warn("producer epoch registration failed", "error", errClass(err))
						}
						e.notBefore = time.Now().Add(retryDelay(e.attempts))
					case restage:
						e.uploaded = len(e.p.Record.Blobs) == 0
						e.attempts++
						e.notBefore = time.Now().Add(retryDelay(e.attempts))
					default:
						code := "rejected"
						if res.Error != nil {
							code = string(res.Error.Code)
						}
						p.reject(e.p, code)
						done[e.p.Seq] = true
					}
				}
			}
			if len(delivered) > 0 {
				sort.Slice(delivered, func(i, j int) bool { return delivered[i] < delivered[j] })
				retire <- delivered // read-only from here on
				p.Stats.Delivered.Add(int64(len(delivered)))
				p.Stats.LastDelivered.Store(delivered[len(delivered)-1])
			}
			for _, tr := range traces {
				p.Stats.LastDurableLag.Store(int64(tr.LocalDurableAt.Sub(tr.SealedAt)))
				if p.OnTrace != nil {
					p.OnTrace(tr)
				}
			}
			if p.OnDelivered != nil {
				for i, e := range c.batch {
					if i < len(c.receipt.Results) && c.receipt.Results[i].Receipt != nil && done[e.p.Seq] {
						p.OnDelivered(&e.p.Record, *c.receipt.Results[i].Receipt)
					}
				}
			}
			remove(done)
		case <-changed:
		case <-wait(now):
		}
	}
}

// inlineBlobs reads a record's small parts from its sealed spool files
// (authenticated by the spool key) to send inside a batch.
func (p *Producer) inlineBlobs(pd *spool.Pending) ([]contract.InlineBlob, error) {
	var out []contract.InlineBlob
	for _, b := range pd.Record.Blobs {
		body, _, err := pd.OpenPart(b.Part)
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(body, contract.MaxInlineBlobBytes+1))
		body.Close()
		if err != nil {
			return nil, err
		}
		out = append(out, contract.InlineBlob{Part: b.Part, Data: data})
	}
	return out, nil
}

func (p *Producer) uploadBlobs(ctx context.Context, pd *spool.Pending) error {
	rec := &pd.Record
	for _, b := range rec.Blobs {
		body, size, err := pd.OpenPart(b.Part)
		if err != nil {
			return errors.New("open spool part: " + err.Error())
		}
		_, err = p.client.UploadBlob(ctx, rec.Identity.Epoch, rec.Identity.Sequence, b.Part, b.SHA256, size, body)
		body.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// reject keeps a permanently refused record visible in the spool.
func (p *Producer) reject(pd *spool.Pending, code string) {
	p.Stats.Rejected.Add(1)
	p.log.Error("platform rejected record", "sequence", pd.Seq, "code", code)
	p.spool.MarkRejected(pd.Seq, code)
}

func (p *Producer) batchTrace(e *entry, receipt contract.RecordReceipt, commitMS float64, batch int) Trace {
	rec := &e.p.Record
	tr := Trace{Sequence: e.p.Seq, EvidenceID: rec.Identity.EvidenceID(), Kind: rec.Kind, ObservedAt: rec.ObservedAt, CompletedAt: rec.CompletedAt,
		SealedAt: rec.SealedAt, PickedAt: e.pickedAt, Blobs: len(rec.Blobs), BlobBytes: e.bytes, UploadMS: e.uploadMS, CommitMS: commitMS,
		LocalDurableAt: receipt.LocalDurableAt, DeliveredAt: time.Now().UTC(), Attempts: e.attempts + 1, Duplicate: receipt.Duplicate, Batch: batch}
	if rec.HTTP != nil {
		tr.Stage = rec.HTTP.Stage
	}
	return tr
}

func retryDelay(attempts int) time.Duration {
	d := 100 * time.Millisecond << min(attempts, 6)
	if d > 5*time.Second {
		d = 5 * time.Second
	}
	return d
}
