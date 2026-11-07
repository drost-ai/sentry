// Package ingest serves the producer plane: epoch registration, streamed
// blob staging and atomic record commits, and derives the safe projected
// observation stored with each record.
package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"regexp"

	"github.com/drost-ai/sentry/internal/api"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/targets"
)

// MaxRecordBytes bounds a producer record document (headers are bounded by
// the gateway listener; this leaves room for JSON escaping).
const MaxRecordBytes = 4 << 20

const maxPreparedBatches = 2

// Extender adds derived rows (for example request features) inside the
// committing transaction and may enrich the projection.
type Extender func(tx *store.Tx, rec *contract.ProducerRecord, evidenceID string, cfg contract.TargetConfig, obs *contract.Observation) error

// Service implements the producer routes.
type Service struct {
	store        *store.Store
	log          *slog.Logger
	extenders    []projectionExtender
	preparing    chan struct{}
	inlineCommit bool
}

// EnableInlineCommitExperiment must be called before serving. It composes only
// small catalog-stored inline bodies; defaults and separate staging stay intact.
func (s *Service) EnableInlineCommitExperiment() { s.inlineCommit = true }

// New creates the ingest service.
func New(st *store.Store, log *slog.Logger) *Service {
	return &Service{store: st, log: log, preparing: make(chan struct{}, maxPreparedBatches)}
}

// AddExtender registers a projection extender.
func (s *Service) AddExtender(e Extender) { s.AddPreparedExtender(e, nil) }

// A preparer may compute immutable input-derived data before writer admission.
// It must not mutate the record or publish anything. The returned extenders
// still run inside every committing attempt and must recheck any mutable
// input they used. A nil or incorrectly sized result uses ordinary extenders.
type ExtenderPreparer func(*store.Store, []*contract.ProducerRecord) []Extender
type InlineExtenderPreparer func(*store.Store, []*contract.ProducerRecord, []store.InlineBlob) []Extender
type projectionExtender struct {
	commit  Extender
	prepare ExtenderPreparer
	inline  InlineExtenderPreparer
}

func (s *Service) AddPreparedExtender(e Extender, prepare ExtenderPreparer) {
	s.AddPreparedExtenderWithInline(e, prepare, nil)
}

func (s *Service) AddPreparedExtenderWithInline(e Extender, prepare ExtenderPreparer, inline InlineExtenderPreparer) {
	s.extenders = append(s.extenders, projectionExtender{commit: e, prepare: prepare, inline: inline})
}

func (s *Service) prepareProjector(b store.ProducerBinding, recs []*contract.ProducerRecord) store.Projector {
	return s.prepareProjectorInline(b, recs, nil)
}

func (s *Service) prepareProjectorInline(b store.ProducerBinding, recs []*contract.ProducerRecord, inputs []store.InlineBlob) store.Projector {
	prepared := make(map[*contract.ProducerRecord][]Extender, len(recs))
	var scoped []*contract.ProducerRecord
	for _, rec := range recs {
		// Preparation grants no access to another producer's data, even if the
		// eventual commit would reject it anyway.
		if rec.Identity.Installation != s.store.Installation() || rec.Identity.Target != b.Target || rec.Identity.Producer != b.Producer {
			continue
		}
		scoped = append(scoped, rec)
		prepared[rec] = make([]Extender, len(s.extenders))
	}
	for i, e := range s.extenders {
		var batch []Extender
		if e.inline != nil && len(inputs) > 0 && len(scoped) > 0 {
			batch = e.inline(s.store, scoped, inputs)
		} else if e.prepare != nil && len(scoped) > 0 {
			batch = e.prepare(s.store, scoped)
		}
		for j, rec := range scoped {
			prepared[rec][i] = e.commit
			if len(batch) == len(scoped) && batch[j] != nil {
				prepared[rec][i] = batch[j]
			}
		}
	}
	return func(tx *store.Tx, rec *contract.ProducerRecord, id string) (contract.Observation, error) {
		return s.project(tx, rec, id, prepared[rec])
	}
}

// Bound speculative prefix buffers and computed results through publication,
// rather than accumulating prepared requests behind the writer. Existing
// request/body limits still apply. Cancellation while queued starts no work.
func (s *Service) commitPrepared(ctx context.Context, b store.ProducerBinding, recs []*contract.ProducerRecord) ([]store.CommitResult, error) {
	return s.commitPreparedInline(ctx, b, recs, nil, nil)
}

func (s *Service) commitPreparedInline(ctx context.Context, b store.ProducerBinding, recs []*contract.ProducerRecord, inputs []store.InlineBlob, owners []int) ([]store.CommitResult, error) {
	select {
	case s.preparing <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-s.preparing }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	project := s.prepareProjectorInline(b, recs, inputs)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if inputs != nil {
		return s.store.CommitRecordsWithInline(b, recs, inputs, owners, project)
	}
	return s.store.CommitRecords(b, recs, project)
}

func binding(c *api.Call) (store.ProducerBinding, error) {
	p := c.Principal
	if p.Role != contract.RoleProducer || p.Target == "" || p.Producer == "" {
		return store.ProducerBinding{}, contract.Errorf(contract.ErrForbiddenRole, "producer principal is not bound to a target")
	}
	return store.ProducerBinding{Principal: p.PrincipalID, Target: p.Target, Producer: p.Producer}, nil
}

var shaRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Register installs the producer handlers.
func (s *Service) Register(srv *api.Server) {
	srv.Handle("registerEpoch", func(c *api.Call) (any, error) {
		b, err := binding(c)
		if err != nil {
			return nil, err
		}
		var req contract.ProducerEpochRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		return s.store.RegisterEpoch(b, req.Epoch)
	})
	srv.Handle("producerState", func(c *api.Call) (any, error) {
		b, err := binding(c)
		if err != nil {
			return nil, err
		}
		return s.store.ProducerState(b)
	})
	srv.Handle("settleEpoch", func(c *api.Call) (any, error) {
		b, err := binding(c)
		if err != nil {
			return nil, err
		}
		var req contract.ProducerSettlement
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		return s.store.Settle(b, req)
	})
	srv.Handle("uploadBlob", func(c *api.Call) (any, error) {
		b, err := binding(c)
		if err != nil {
			return nil, err
		}
		var seq uint64
		if _, err := parseUint(c.Param("sequence"), &seq); err != nil || seq == 0 {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "sequence must be a positive integer")
		}
		sha := c.Request.Header.Get("Sentry-Content-SHA256")
		if !shaRE.MatchString(sha) {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "Sentry-Content-SHA256 must be 64 lowercase hex digits")
		}
		return s.store.StageBlob(b, c.Param("epoch"), seq, c.Param("part"), sha, c.Request.Body)
	})
	srv.Handle("commitRecord", func(c *api.Call) (any, error) {
		b, err := binding(c)
		if err != nil {
			return nil, err
		}
		var rec contract.ProducerRecord
		if err := contract.Decode(c.Request.Body, MaxRecordBytes, &rec); err != nil {
			return nil, err
		}
		if err := requireRecordCapabilities(&rec); err != nil {
			return nil, err
		}
		results, err := s.commitPrepared(c.Request.Context(), b, []*contract.ProducerRecord{&rec})
		if err != nil {
			return nil, err
		}
		return results[0].Receipt, results[0].Err
	})
	srv.Handle("commitRecordBatch", func(c *api.Call) (any, error) {
		b, err := binding(c)
		if err != nil {
			return nil, err
		}
		return s.commitBatch(c.Request.Context(), b, c.Request.Body)
	})
}

// batchEnvelope is a producer batch whose records are decoded one by one,
// so a malformed record is rejected alone instead of failing its batch.
type batchEnvelope struct {
	Format  string                `json:"format"`
	Records []json.RawMessage     `json:"records"`
	Blobs   []contract.InlineBlob `json:"blobs,omitempty"`
}

// CommitBatch commits a producer batch (docs/e03-custody-contract.md
// section 4.2): every record is decoded and validated on its own, the valid
// ones are committed in order under per-record savepoints of one
// group-committed catalog transaction, and the result lists a durable
// receipt or a rejection for each record, in request order.
func (s *Service) CommitBatch(b store.ProducerBinding, body io.Reader) (contract.ProducerBatchReceipt, error) {
	return s.commitBatch(context.Background(), b, body)
}
func (s *Service) commitBatch(ctx context.Context, b store.ProducerBinding, body io.Reader) (contract.ProducerBatchReceipt, error) {
	out := contract.ProducerBatchReceipt{Format: contract.FormatProducerBatchReceipt, Results: []contract.BatchResult{}}
	data, err := io.ReadAll(io.LimitReader(body, contract.MaxBatchBytes+1))
	if err != nil {
		return out, contract.Errorf(contract.ErrInvalidRequest, "could not read request body")
	}
	if len(data) > contract.MaxBatchBytes {
		return out, contract.Errorf(contract.ErrPayloadTooLarge, "batch exceeds %d bytes", contract.MaxBatchBytes)
	}
	var env batchEnvelope
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil || env.Format != contract.FormatProducerBatch {
		return out, contract.Errorf(contract.ErrSchemaViolation, "body is not a %s document", contract.FormatProducerBatch)
	}
	if len(env.Records) == 0 || len(env.Records) > contract.MaxBatchRecords {
		return out, contract.Errorf(contract.ErrSchemaViolation, "a batch holds 1 to %d records", contract.MaxBatchRecords)
	}
	if len(env.Blobs) > 4*contract.MaxBatchRecords {
		return out, contract.Errorf(contract.ErrSchemaViolation, "a batch holds at most %d inline blobs", 4*contract.MaxBatchRecords)
	}
	recs := make([]*contract.ProducerRecord, len(env.Records))
	results := make([]contract.BatchResult, len(env.Records))
	var valid []*contract.ProducerRecord
	var validIdx []int
	for i, raw := range env.Records {
		results[i] = contract.BatchResult{Index: i}
		var rec contract.ProducerRecord
		err := contract.DecodeBytes(raw, &rec)
		if err == nil {
			err = requireRecordCapabilities(&rec)
		}
		if err == nil {
			results[i].EvidenceID = rec.Identity.EvidenceID()
			recs[i] = &rec
			valid = append(valid, &rec)
			validIdx = append(validIdx, i)
			continue
		}
		reject(&results[i], err)
	}
	var combined []store.InlineBlob
	var combinedOwners []int
	if s.inlineCommit {
		inputs, owners, err := s.inlineInputs(env.Blobs, recs, results)
		if err != nil {
			return out, err
		}
		if s.store.InlineCommitSupported(inputs) {
			combined = inputs
			combinedOwners = owners
		} else if err := s.stageInputs(b, inputs, owners, results); err != nil {
			return out, err
		}
	} else if err := s.stageInline(b, env.Blobs, recs, results); err != nil {
		return out, err
	}
	valid, validIdx = valid[:0], validIdx[:0]
	for i, rec := range recs {
		if rec != nil && results[i].Status == "" {
			valid = append(valid, rec)
			validIdx = append(validIdx, i)
		}
	}
	if len(valid) > 0 || combined != nil {
		if combined != nil {
			indexes := make(map[int]int, len(validIdx))
			for j, i := range validIdx {
				indexes[i] = j
			}
			for j, i := range combinedOwners {
				if index, found := indexes[i]; found {
					combinedOwners[j] = index
				} else {
					combinedOwners[j] = -1
				}
			}
		}
		committed, err := s.commitPreparedInline(ctx, b, valid, combined, combinedOwners)
		if err != nil {
			return out, err
		}
		for j, r := range committed {
			res := &results[validIdx[j]]
			if r.Err != nil {
				reject(res, r.Err)
				continue
			}
			receipt := r.Receipt
			res.Receipt, res.Status = &receipt, contract.BatchCommitted
			if receipt.Duplicate {
				res.Status = contract.BatchDuplicate
			}
		}
	}
	out.Results = results
	return out, nil
}

// stageInline stages a batch's inline bodies together (store.StageBlobs).
// Each must belong to a valid record of the batch that references that part
// with that size; a body that cannot be staged rejects its record.
func (s *Service) stageInline(b store.ProducerBinding, blobs []contract.InlineBlob, recs []*contract.ProducerRecord, results []contract.BatchResult) error {
	inputs, owners, err := s.inlineInputs(blobs, recs, results)
	if err != nil {
		return err
	}
	return s.stageInputs(b, inputs, owners, results)
}

func (s *Service) inlineInputs(blobs []contract.InlineBlob, recs []*contract.ProducerRecord, results []contract.BatchResult) ([]store.InlineBlob, []int, error) {
	var inputs []store.InlineBlob
	var owners []int
	for _, ib := range blobs {
		if ib.Record < 0 || ib.Record >= len(recs) {
			return nil, nil, contract.Errorf(contract.ErrSchemaViolation, "inline blob names record %d, outside the batch", ib.Record)
		}
		rec := recs[ib.Record]
		if rec == nil || results[ib.Record].Status != "" {
			continue // the record was already rejected
		}
		var ref *contract.BlobRef
		for i := range rec.Blobs {
			if rec.Blobs[i].Part == ib.Part {
				ref = &rec.Blobs[i]
			}
		}
		if ref == nil || ref.Size != int64(len(ib.Data)) || len(ib.Data) > contract.MaxInlineBlobBytes {
			reject(&results[ib.Record], contract.Errorf(contract.ErrInvalidRequest, "inline blob %s does not match a blob of its record (or exceeds %d bytes)", ib.Part, contract.MaxInlineBlobBytes))
			continue
		}
		inputs = append(inputs, store.InlineBlob{Epoch: rec.Identity.Epoch, Seq: rec.Identity.Sequence, Part: ib.Part, SHA256: ref.SHA256, Data: ib.Data})
		owners = append(owners, ib.Record)
	}
	return inputs, owners, nil
}

func (s *Service) stageInputs(b store.ProducerBinding, inputs []store.InlineBlob, owners []int, results []contract.BatchResult) error {
	if len(inputs) == 0 {
		return nil
	}
	staged, err := s.store.StageBlobs(b, inputs)
	if err != nil {
		return err
	}
	for i, r := range staged {
		if r.Err != nil && results[owners[i]].Status == "" {
			reject(&results[owners[i]], r.Err)
		}
	}
	return nil
}

func reject(res *contract.BatchResult, err error) {
	res.Status = contract.BatchRejected
	var apiErr *contract.APIError
	if !errors.As(err, &apiErr) {
		apiErr = contract.Errorf(contract.ErrInternal, "record could not be committed")
	}
	v := apiErr.Violations
	if len(v) > 16 {
		v = v[:16]
	}
	res.Error = &contract.RecordError{Code: apiErr.Code, Message: apiErr.Message, Violations: v, Details: apiErr.Details}
}

// requireRecordCapabilities refuses record kinds and stages whose
// processing is not implemented in this build, instead of committing
// evidence the platform would misread.
func requireRecordCapabilities(rec *contract.ProducerRecord) error {
	switch {
	case rec.Kind == contract.KindStreamSegment || rec.Stage() != contract.StageFinal:
		return contract.RequireCapability("evidence.incremental_stream_segments")
	case rec.Kind == contract.KindConnection:
		return contract.RequireCapability("evidence.connection_records")
	}
	return nil
}

func parseUint(s string, out *uint64) (bool, error) {
	var n uint64
	if s == "" || len(s) > 20 {
		return false, contract.Errorf(contract.ErrInvalidRequest, "invalid integer")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false, contract.Errorf(contract.ErrInvalidRequest, "invalid integer")
		}
		n = n*10 + uint64(r-'0')
	}
	*out = n
	return true, nil
}

var standardMethod = regexp.MustCompile(`^[A-Z]{1,16}$`)

// ProjectedMethod discloses standard uppercase method tokens only.
func ProjectedMethod(m string) string {
	if standardMethod.MatchString(m) {
		return m
	}
	return "NONSTANDARD"
}

func summary(b contract.BodyAccounting) contract.BodySummary {
	return contract.BodySummary{Declared: b.Declared, Received: b.Received, Forwarded: b.Forwarded, Retained: b.Retained, Complete: b.Complete, Termination: b.Termination}
}

// Project derives the safe observation for a record inside the commit
// transaction. Exact paths, query values, header values, forwarded claims
// and bodies are never copied into it.
func (s *Service) Project(tx *store.Tx, rec *contract.ProducerRecord, evidenceID string) (contract.Observation, error) {
	return s.project(tx, rec, evidenceID, nil)
}
func (s *Service) project(tx *store.Tx, rec *contract.ProducerRecord, evidenceID string, prepared []Extender) (contract.Observation, error) {
	obs := contract.Observation{Gap: rec.Gap}
	cfg, err := targets.Get(tx, rec.Identity.Target)
	if err != nil {
		return obs, err
	}
	if sg := rec.Segment; sg != nil {
		obs.Segment = &contract.SegmentSummary{RequestID: sg.RequestID, Part: sg.Part, Index: sg.Index, Offset: sg.Offset, Length: sg.Length}
	}
	if c := rec.Conn; c != nil {
		obs.Source = sourceSummary(c.ClientIdentity, c.PeerIP, c.ConnectionID, &c.Listener, nil)
		obs.Connection = &contract.ConnectionSummary{Outcome: c.Outcome, ListenerKind: c.Listener.Kind, BytesRead: c.BytesRead}
		if c.TLS != nil {
			obs.Connection.TLSOutcome, obs.Connection.TLSError = c.TLS.Outcome, c.TLS.Error
		}
		if c.Proxy != nil {
			obs.Connection.ProxyOutcome = c.Proxy.Outcome
		}
	}
	if h := rec.HTTP; h != nil {
		obs.Probe = h.Probe != nil
		obs.Source = sourceSummary(h.ClientIdentity, h.Connection.PeerIP, h.Connection.ConnectionID, h.Connection.Listener, h.ForwardedClaims)
		obs.Source.Key = contract.HTTPSourceKey(h)
		rawPath, _, _ := contract.RequestTargetPath(h.Request.RequestURI)
		path := contract.CanonicalPath(rawPath)
		routes := []string{}
		if path.Determinate {
			routes = cfg.MatchingRouteIDs(path.Canonical)
		}
		matches := h.Decision.Matches
		if matches == nil {
			matches = []contract.PolicyMatch{}
		}
		obs.HTTP = &contract.HTTPSummary{
			Method: ProjectedMethod(h.Request.Method), Proto: truncate(h.Request.Proto, 16), Scheme: h.Request.Scheme,
			RouteIDs: routes, PathDeterminate: path.Determinate, Status: h.Response.Status, ResponseOrigin: h.Response.Origin,
			Disposition: h.Decision.Disposition, UpstreamReached: h.Upstream.Attempted, PolicyMatches: matches,
			Request: summary(h.Request.Body), Response: summary(h.Response.Body), Upgraded: h.Upgrade != nil,
			TLS: h.Connection.TLS != nil, DurationMS: rec.CompletedAt.Sub(rec.ObservedAt).Milliseconds(),
			RequestID: h.RequestID, Attempts: len(h.Upstream.Attempts), BodyInspection: h.Decision.Inspection,
			Modifications: h.Response.Modifications,
		}
		if h.Connection.TLS != nil {
			obs.HTTP.ALPN = h.Connection.TLS.NegotiatedALPN
		}
		obs.Stage = h.Stage
	}
	for i, e := range s.extenders {
		fn := e.commit
		if prepared != nil {
			fn = prepared[i]
		}
		if err := fn(tx, rec, evidenceID, cfg, &obs); err != nil {
			return obs, err
		}
	}
	return obs, nil
}

// sourceSummary projects a client identity. peer_ip is always the transport
// peer; client_ip is the qualified client address (empty when unresolved).
func sourceSummary(id contract.ClientIdentity, peerIP, connectionID string, l *contract.ListenerInfo, claims map[string][]string) *contract.SourceSummary {
	resolution := id.Method
	if !id.Resolved() {
		resolution = contract.ResolutionUnresolved
	}
	sum := &contract.SourceSummary{
		Key: contract.SourceKey(id, connectionID), PeerIP: peerIP, Resolution: resolution, ClientIP: id.IP,
		ForwardedClaimsPresent: len(claims) > 0, ForwardedClaimHeaders: len(claims), UnresolvedReason: id.Reason,
	}
	if id.TrustRule != contract.DirectTrustRule || id.TrustRevision > 1 {
		sum.TrustRule, sum.TrustRevision = id.TrustRule, id.TrustRevision
	}
	if l != nil {
		sum.ListenerKind = l.Kind
	}
	return sum
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
