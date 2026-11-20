package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/assessments"
	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/features"
	"github.com/drost-ai/sentry/internal/store"
)

// Bounds on scanning work per request.
const (
	observationScanLimit = 5000
	eventScanLimit       = 5000
)

// RegisterEvidence installs the public evidence, event, incident and
// assessment handlers. det may be nil in tests that do not run detection.
func (s *Server) RegisterEvidence(det *detect.Detector) {
	s.detector = det
	s.Handle("queryObservations", s.queryObservations)
	s.Handle("getObservation", s.getObservation)
	s.Handle("accessRawEvidence", s.accessRaw)
	s.Handle("readRawBody", s.readRawBody)
	s.Handle("getCustody", s.getCustody)
	s.Handle("listCustody", s.listCustody)
	s.registerTransactions()
	s.Handle("queryRequestFeatures", s.queryFeatures)
	s.Handle("readEvents", s.readEvents)
	s.Handle("listIncidents", s.listIncidents)
	s.Handle("getIncident", s.getIncident)
	s.Handle("getIncidentRevision", s.getIncidentRevision)
	s.Handle("closeIncident", s.closeIncident)
	s.Handle("getIncidentLifecycle", s.getIncidentLifecycle)
	s.Handle("submitAssessment", s.submitAssessment)
	s.Handle("getAssessment", s.getAssessment)
}

func notFound() error { return contract.Errorf(contract.ErrNotFound, "not found") }

// scopedObservation loads an observation and hides it unless its target is
// in the caller's scope.
func (s *Server) scopedObservation(tx *store.Tx, scope auth.Scope, evidenceID string) (contract.Observation, error) {
	if !contract.ValidEvidenceID(evidenceID) {
		return contract.Observation{}, contract.Errorf(contract.ErrInvalidRequest, "malformed evidence id")
	}
	obs, found, err := tx.Observation(evidenceID)
	if err != nil {
		return obs, err
	}
	if !found {
		// A sensor record (E05) is served by the sensor routes; an HTTP
		// route says so explicitly rather than misreading it.
		if err := sensorEvidenceError(tx, scope, evidenceID); err != nil {
			return obs, err
		}
		// Derived history expired: the tombstone says so to principals in
		// its target's scope (no cross-target disclosure).
		if tomb, err := tx.RecordTombstone(evidenceID); err != nil {
			return obs, err
		} else if tomb != nil && tomb.DerivedExpiredAt != nil && scope.CoversTarget(tomb.Target) {
			return obs, contract.Errorf(contract.ErrEvidenceExpired, "the evidence expired under retention")
		}
		return obs, s.evidenceNotFound()
	}
	if !scope.CoversTarget(obs.Target) {
		return obs, s.evidenceNotFound()
	}
	return obs, nil
}

func (s *Server) view(c *Call, fn func(tx *store.Tx, scope auth.Scope) error) error {
	return s.opts.Store.View(func(tx *store.Tx) error {
		scope, err := auth.LoadScope(tx, c.Principal, s.opts.Store.Now())
		if err != nil {
			return err
		}
		return fn(tx, scope)
	})
}

func (s *Server) queryObservations(c *Call) (any, error) {
	var q contract.ObservationQuery
	if err := c.DecodeJSON(&q); err != nil {
		return nil, err
	}
	scope, err := c.Scope()
	if err != nil {
		return nil, err
	}
	if err := scope.RequireTarget(q.Target); err != nil {
		return nil, err
	}
	limit := q.Limit
	if limit == 0 {
		limit = contract.DefaultQueryLimit
	}
	keep := func(o *contract.Observation) bool {
		if o.Probe && !q.IncludeProbes {
			return false
		}
		if len(q.Kinds) > 0 && !has(q.Kinds, o.Kind) {
			return false
		}
		if o.HTTP == nil {
			return len(q.Methods) == 0 && len(q.RouteIDs) == 0 && q.StatusMin == 0 && q.StatusMax == 0 && q.SourceKey == "" && q.Disposition == ""
		}
		if len(q.Methods) > 0 && !has(q.Methods, o.HTTP.Method) {
			return false
		}
		if len(q.RouteIDs) > 0 && !intersects(q.RouteIDs, o.HTTP.RouteIDs) {
			return false
		}
		if q.StatusMin != 0 && o.HTTP.Status < q.StatusMin || q.StatusMax != 0 && o.HTTP.Status > q.StatusMax {
			return false
		}
		if q.SourceKey != "" && (o.Source == nil || o.Source.Key != q.SourceKey) {
			return false
		}
		if q.Disposition != "" && o.HTTP.Disposition != q.Disposition {
			return false
		}
		return true
	}
	obs, next, scanned, err := s.opts.Store.QueryObservations(store.ObservationScan{Target: q.Target, Since: q.Since, Until: q.Until, After: q.After, Limit: limit, ScanLimit: observationScanLimit, Keep: keep})
	if errors.Is(err, store.ErrBadPageToken) || (q.After != "" && !strings.HasPrefix(q.After, "o1_")) {
		return nil, contract.Errorf(contract.ErrInvalidRequest, "invalid page token")
	}
	if err != nil {
		return nil, err
	}
	return contract.ObservationPage{Observations: obs, Next: next, Scanned: scanned, Limit: limit}, nil
}

func (s *Server) getObservation(c *Call) (any, error) {
	var out contract.Observation
	err := s.view(c, func(tx *store.Tx, scope auth.Scope) error {
		var err error
		out, err = s.scopedObservation(tx, scope, c.Param("evidence_id"))
		return err
	})
	return out, err
}

// rawGrant authorizes and audits a raw read, recording where its bytes
// will come from (local custody or the archive). Denials are audited too,
// in their own transaction so the record survives the failed request.
func (s *Server) rawGrant(c *Call, evidenceID, reason string) (contract.Observation, uint64, string, error) {
	var obs contract.Observation
	var auditSeq uint64
	var source string
	var denial error
	finishStage := s.rawReadStage(c, "authorization_and_audit")
	err := s.opts.Store.UpdateLane(catalog.LaneInteractive, func(tx *store.Tx) error {
		denial, auditSeq, source = nil, 0, ""
		scope, err := auth.LoadScope(tx, c.Principal, s.opts.Store.Now())
		if err != nil {
			return err
		}
		obs, err = s.scopedObservation(tx, scope, evidenceID)
		if err != nil {
			return err
		}
		if _, err := scope.RequireCapability(obs.Target, contract.CapRawRead); err != nil {
			denial = err
			return nil
		}
		if source, err = s.rawSource(tx, evidenceID); err != nil {
			return err
		}
		auditSeq, err = tx.AuditSeq(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "evidence.raw_read", Target: obs.Target, Subject: evidenceID, Outcome: "allowed", Source: source, Reason: reason})
		return err
	})
	finishStage(err)
	if err != nil {
		return obs, 0, "", err
	}
	if denial != nil {
		s.opts.Store.UpdateLane(catalog.LaneInteractive, func(tx *store.Tx) error {
			return tx.Audit(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "evidence.raw_read", Target: obs.Target, Subject: evidenceID, Outcome: "denied", Code: string(contract.ErrRawReadNotGranted), Reason: reason})
		})
		return obs, 0, "", denial
	}
	return obs, auditSeq, source, nil
}

func (s *Server) accessRaw(c *Call) (any, error) {
	var req contract.RawAccessRequest
	if err := c.DecodeJSON(&req); err != nil {
		return nil, err
	}
	evidenceID := c.Param("evidence_id")
	obs, auditSeq, source, err := s.rawGrant(c, evidenceID, req.Reason)
	if err != nil {
		return nil, err
	}
	rec, _, err := s.opts.Store.RawRecord(evidenceID)
	if err != nil {
		s.auditFailure(c, obs.Target, evidenceID, source, err, req.Reason)
		return nil, retrievalError(err)
	}
	if !req.IncludeTLSChannelBinding && rec.HTTP != nil && rec.HTTP.Connection.TLS != nil &&
		rec.HTTP.Connection.TLS.ChannelBinding != "" {
		// Preserve the original raw response shape for existing readers.
		// Never mutate the verified stored record.
		copyRecord := *rec
		httpRecord := *rec.HTTP
		tlsInfo := *httpRecord.Connection.TLS
		tlsInfo.ChannelBinding = ""
		httpRecord.Connection.TLS = &tlsInfo
		copyRecord.HTTP = &httpRecord
		rec = &copyRecord
	}
	out := contract.RawEvidence{Format: contract.FormatRawEvidence, EvidenceID: evidenceID, Record: *rec, Durability: obs.Durability, Verified: true, AccessAudit: "audit_" + strconv.FormatUint(auditSeq, 10), BodyURLs: []contract.BodyURL{}}
	for _, b := range rec.Blobs {
		out.BodyURLs = append(out.BodyURLs, contract.BodyURL{Part: b.Part, Path: "/v1/evidence/" + evidenceID + "/body/" + b.Part, Size: b.Size})
	}
	return out, nil
}

func (s *Server) readRawBody(c *Call) (any, error) {
	evidenceID, part := c.Param("evidence_id"), c.Param("part")
	if !contract.ValidPart(part) {
		return nil, contract.Errorf(contract.ErrInvalidRequest, "unknown part")
	}
	obs, _, source, err := s.rawGrant(c, evidenceID, "body:"+part)
	if err != nil {
		return nil, err
	}
	finishOpen := s.rawReadStage(c, "body_resolution")
	body, err := s.opts.Store.OpenBody(evidenceID, part)
	finishOpen(err)
	if errors.Is(err, os.ErrNotExist) {
		return nil, notFound()
	}
	if err != nil {
		s.auditFailure(c, obs.Target, evidenceID, source, err, "body:"+part)
		return nil, retrievalError(err)
	}
	defer body.Close()
	finishHeader := s.rawReadStage(c, "header_record")
	rec, _, err := s.opts.Store.RawRecord(evidenceID)
	finishHeader(err)
	if err != nil {
		s.auditFailure(c, obs.Target, evidenceID, source, err, "body:"+part)
		return nil, retrievalError(err)
	}
	w := c.Writer
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(body.Size, 10))
	for _, b := range rec.Blobs {
		if b.Part == part {
			w.Header().Set("Sentry-Content-SHA256", b.SHA256)
		}
	}
	c.MarkStreamed(http.StatusOK)
	w.WriteHeader(http.StatusOK)
	finishTransfer := s.rawReadStage(c, "body_transfer")
	_, copyErr := io.Copy(w, body)
	if copyErr != nil || !body.Verified() {
		finishTransfer(store.ErrIntegrity)
	} else {
		finishTransfer(nil)
	}
	if err := copyErr; err != nil || !body.Verified() {
		// Never let a client receive unverified bytes as a complete body:
		// abort the connection so the transfer is visibly truncated.
		s.log.Error("raw body stream aborted", "request_id", c.RequestID, "integrity", errors.Is(err, store.ErrIntegrity))
		if err == nil {
			err = fmt.Errorf("%w: body did not verify", store.ErrIntegrity)
		}
		s.auditFailure(c, obs.Target, evidenceID, source, err, "body:"+part)
		panic(http.ErrAbortHandler)
	}
	return nil, nil
}

func (s *Server) queryFeatures(c *Call) (any, error) {
	var q contract.FeatureQuery
	if err := c.DecodeJSON(&q); err != nil {
		return nil, err
	}
	page := contract.FeaturePage{Features: []contract.RequestFeatures{}}
	err := s.view(c, func(tx *store.Tx, scope auth.Scope) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		page.Features = page.Features[:0]
		if err := scope.RequireTarget(q.Target); err != nil {
			return err
		}
		for _, id := range q.EvidenceIDs {
			obs, err := s.scopedObservation(tx, scope, id)
			if err != nil {
				return err
			}
			if obs.Target != q.Target {
				return notFound()
			}
			f, found, err := features.Get(tx, id)
			if err != nil {
				return err
			}
			if found {
				page.Features = append(page.Features, f)
			}
		}
		return nil
	})
	return page, err
}

func (s *Server) readEvents(c *Call) (any, error) {
	query := c.Request.URL.Query()
	limit := contract.DefaultEventBatch
	if v := query.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "limit must be a positive integer")
		}
		if n > contract.MaxEventBatch {
			return nil, contract.Errorf(contract.ErrQueryTooLarge, "limit exceeds %d", contract.MaxEventBatch)
		}
		limit = n
	}
	wait := time.Duration(0)
	if v := query.Get("wait"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "wait must be a non-negative integer")
		}
		if time.Duration(n)*time.Second > contract.MaxEventWait {
			return nil, contract.Errorf(contract.ErrQueryTooLarge, "wait exceeds %s", contract.MaxEventWait)
		}
		wait = time.Duration(n) * time.Second
	}
	types := map[string]bool{}
	if v := query.Get("types"); v != "" {
		for _, t := range strings.Split(v, ",") {
			if !has(contract.EventTypes, t) {
				return nil, contract.Errorf(contract.ErrInvalidRequest, "unknown event type")
			}
			types[t] = true
		}
	}
	lineage := s.opts.Store.RestoreLineage()
	generation := len(lineage)
	cursor, err := contract.DecodeCursor(s.opts.Store.Installation(), lineage, query.Get("cursor"))
	if errors.Is(err, contract.ErrDiscardedCursor) {
		// Its positions may name different events here (one backup
		// restored twice): never continue it.
		return nil, contract.Errorf(contract.ErrCursorExpired, "the cursor was issued in a recovery history this platform does not continue (a discarded restore, or another copy restored from the same backup); resume from the beginning or from a cursor issued since restore %s", s.opts.Store.Incarnation()).
			WithDetail("restore_id", s.opts.Store.Incarnation())
	}
	if err != nil {
		return nil, contract.Errorf(contract.ErrCursorInvalid, "cursor is malformed or belongs to another installation")
	}
	if cursor.Generation < generation {
		// Issued before a restore: valid up to each later restore point;
		// beyond one, its events were lost (never fabricated continuity).
		var points []store.RestorePoint
		if err := s.opts.Store.View(func(tx *store.Tx) error { points, err = tx.RestorePoints(); return err }); err != nil {
			return nil, err
		}
		for _, p := range points[cursor.Generation:] {
			if cursor.Sequence > p.JournalHead {
				return nil, contract.Errorf(contract.ErrCursorExpired, "the platform was restored from backup %s: events after sequence %d were lost; resume from a cursor at or before it", p.BackupID, p.JournalHead).
					WithDetail("restore_point_sequence", strconv.FormatUint(p.JournalHead, 10))
			}
		}
	}
	scope, err := c.Scope()
	if err != nil {
		return nil, err
	}
	if len(scope.Grants) == 0 {
		return nil, contract.Errorf(contract.ErrNoGrant, "no active grant")
	}
	target := query.Get("target")
	if target != "" {
		if err := scope.RequireTarget(target); err != nil {
			return nil, err
		}
	}
	if len(types) == 0 {
		// An unfiltered read returns the E01-E04 event types only; sensor
		// events (E05) are read by naming them.
		for _, t := range contract.LegacyEventTypes {
			types[t] = true
		}
	}
	keep := func(e *contract.Event) bool {
		if target != "" && e.Target != target {
			return false
		}
		if !scope.CoversTarget(e.Target) {
			return false
		}
		return types[e.Type]
	}
	read := func() ([]contract.Event, uint64, uint64, uint64, error) {
		return s.opts.Store.ReadEvents(cursor.Sequence, limit, eventScanLimit, keep)
	}
	events, last, head, floor, err := read()
	waited := false
	if err == nil && len(events) == 0 && last == head && wait > 0 {
		ctx, cancel := s.waitContext(c.Request, wait)
		waited = s.opts.Store.WaitForEvents(ctx, head)
		cancel()
		cursor.Sequence = last
		events, last, head, floor, err = read()
	}
	switch {
	case errors.Is(err, store.ErrCursorExpired):
		return nil, contract.Errorf(contract.ErrCursorExpired, "cursor is older than the retained journal").WithDetail("floor_sequence", strconv.FormatUint(floor, 10))
	case errors.Is(err, store.ErrCursorAhead):
		return nil, contract.Errorf(contract.ErrCursorInvalid, "cursor is beyond the journal head")
	case err != nil:
		return nil, err
	}
	if events == nil {
		events = []contract.Event{}
	}
	next := contract.Cursor{Installation: s.opts.Store.Installation(), Sequence: last, Generation: generation}
	if generation > 0 {
		next.Restore = lineage[generation-1]
	}
	return contract.EventPage{Events: events, NextCursor: next.Encode(), HeadSequence: head, FloorSeq: floor, Waited: waited}, nil
}

func (s *Server) listIncidents(c *Call) (any, error) {
	target := c.Request.URL.Query().Get("target")
	limit := 50
	if v := c.Request.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "limit must be a positive integer")
		}
		if n > contract.MaxQueryLimit {
			return nil, contract.Errorf(contract.ErrQueryTooLarge, "limit exceeds %d", contract.MaxQueryLimit)
		}
		limit = n
	}
	if !contract.ValidName(target) {
		return nil, contract.Errorf(contract.ErrInvalidRequest, "target is required")
	}
	var out contract.IncidentList
	err := s.view(c, func(tx *store.Tx, scope auth.Scope) error {
		if err := scope.RequireTarget(target); err != nil {
			return err
		}
		var err error
		out.Incidents, err = detect.List(tx, target, limit)
		return err
	})
	return out, err
}

func (s *Server) incidentInScope(tx *store.Tx, scope auth.Scope, id string) error {
	if !contract.ValidID("in", id) {
		return contract.Errorf(contract.ErrInvalidRequest, "malformed incident id")
	}
	_, target, found, err := detect.CurrentRevision(tx, id)
	if err != nil {
		return err
	}
	if !found || !scope.CoversTarget(target) {
		return notFound()
	}
	return nil
}

func (s *Server) getIncident(c *Call) (any, error) {
	var out contract.IncidentRevision
	err := s.view(c, func(tx *store.Tx, scope auth.Scope) error {
		if err := s.incidentInScope(tx, scope, c.Param("incident_id")); err != nil {
			return err
		}
		var err error
		out, _, err = detect.Current(tx, s.detector, c.Param("incident_id"))
		return err
	})
	return out, err
}

// closeIncident ends an incident (docs/incident-protection-lifecycle.md).
// Every request, a retry included, is authorised against the caller's
// current grants in its own transaction. An incident out of scope is not
// found; in scope without incident.close it is refused.
func (s *Server) closeIncident(c *Call) (any, error) {
	var req contract.CloseIncidentRequest
	if err := c.DecodeJSON(&req); err != nil {
		return nil, err
	}
	id := c.Param("incident_id")
	var out contract.IncidentLifecycle
	err := s.opts.Store.UpdateLane(catalog.LaneInteractive, func(tx *store.Tx) error {
		scope, err := auth.LoadScope(tx, c.Principal, s.opts.Store.Now())
		if err != nil {
			return err
		}
		if err := s.incidentInScope(tx, scope, id); err != nil {
			return err
		}
		_, target, _, err := detect.CurrentRevision(tx, id)
		if err != nil {
			return err
		}
		if _, err := scope.RequireCapability(target, contract.CapIncidentClose); err != nil {
			return err
		}
		closed, _, err := s.detector.Close(tx, id, c.Principal.PrincipalID, req.Revision, req.EnvelopeRevision)
		var changed *detect.ErrIncidentChanged
		if errors.As(err, &changed) {
			return contract.Errorf(contract.ErrStaleRevision, "the incident is not at the named revisions; read it again before closing").
				WithDetail("revision", strconv.Itoa(changed.Revision)).WithDetail("envelope_revision", strconv.Itoa(changed.Envelope))
		}
		if errors.Is(err, os.ErrNotExist) {
			return notFound()
		}
		if err != nil {
			return err
		}
		if closed {
			// A repeat of the committed close writes no second entry.
			if err := tx.Audit(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "incident.close", Target: target, Subject: id, Outcome: "allowed", Reason: req.Reason}); err != nil {
				return err
			}
		}
		out, _, err = detect.Lifecycle(tx, id)
		return err
	})
	return out, err
}

func (s *Server) getIncidentLifecycle(c *Call) (any, error) {
	var out contract.IncidentLifecycle
	err := s.view(c, func(tx *store.Tx, scope auth.Scope) error {
		if err := s.incidentInScope(tx, scope, c.Param("incident_id")); err != nil {
			return err
		}
		var err error
		out, _, err = detect.Lifecycle(tx, c.Param("incident_id"))
		return err
	})
	return out, err
}

func (s *Server) getIncidentRevision(c *Call) (any, error) {
	rev, err := strconv.Atoi(c.Param("revision"))
	if err != nil || rev < 1 {
		return nil, contract.Errorf(contract.ErrInvalidRequest, "revision must be a positive integer")
	}
	var out contract.IncidentRevision
	err = s.view(c, func(tx *store.Tx, scope auth.Scope) error {
		if err := s.incidentInScope(tx, scope, c.Param("incident_id")); err != nil {
			return err
		}
		var found bool
		var err error
		out, found, err = detect.Revision(tx, c.Param("incident_id"), rev)
		if err == nil && !found {
			return notFound()
		}
		return err
	})
	return out, err
}

func (s *Server) submitAssessment(c *Call) (any, error) {
	var req contract.AssessmentRequest
	if err := c.DecodeJSON(&req); err != nil {
		return nil, err
	}
	canonical, _ := json.Marshal(req)
	digest := s.opts.Store.MAC([]byte("assessment"), canonical)
	var out contract.Assessment
	err := s.opts.Store.UpdateLane(catalog.LaneInteractive, func(tx *store.Tx) error {
		scope, err := auth.LoadScope(tx, c.Principal, s.opts.Store.Now())
		if err != nil {
			return err
		}
		grant, err := scope.RequireCapability(req.Target, contract.CapAssessmentSubmit)
		if err != nil {
			return err
		}
		idemKey := c.Principal.PrincipalID + "\x00" + req.IdempotencyKey
		var prior assessments.IdemEntry
		if found, err := tx.Get(assessments.IdemBucket, idemKey, &prior); err != nil {
			return err
		} else if found {
			if prior.Digest != digest {
				return contract.Errorf(contract.ErrIdempotencyConflict, "idempotency key was used with a different assessment")
			}
			out, _, err = assessments.Get(tx, prior.AssessmentID)
			return err
		}
		for _, id := range req.Citations {
			// HTTP or sensor (E05) evidence of the target.
			ce, found, err := tx.CitedEvidence(id)
			if err != nil {
				return err
			}
			if !found || ce.Target != req.Target {
				return contract.Errorf(contract.ErrCitationInvalid, "citation is not evidence of this target").WithDetail("evidence_id", id)
			}
		}
		if req.IncidentID != "" {
			current, target, found, err := detect.CurrentRevision(tx, req.IncidentID)
			if err != nil {
				return err
			}
			if !found || target != req.Target {
				return contract.Errorf(contract.ErrCitationInvalid, "incident is not on this target")
			}
			if req.IncidentRevision != current {
				return contract.Errorf(contract.ErrStaleRevision, "incident revision %d is not current (current is %d)", req.IncidentRevision, current).WithDetail("current_revision", strconv.Itoa(current))
			}
			rev, _, err := detect.Revision(tx, req.IncidentID, current)
			if err != nil {
				return err
			}
			cited := false
			for _, id := range req.Citations {
				if detect.EvidenceInIncident(rev, id) {
					cited = true
				}
			}
			if !cited {
				return contract.Errorf(contract.ErrCitationInvalid, "at least one citation must be evidence of the cited incident revision")
			}
		}
		out = contract.Assessment{
			Format: contract.FormatAssessment, AssessmentID: contract.NewID("as"), Target: req.Target, Principal: c.Principal.PrincipalID,
			GrantID: grant.GrantID, GrantRevision: grant.Revision, IncidentID: req.IncidentID, IncidentRevision: req.IncidentRevision,
			Citations: req.Citations, Verdict: req.Verdict, Confidence: req.Confidence, Summary: req.Summary,
			AgentName: req.AgentName, AgentVersion: req.AgentVersion, ArchiveAtSubmit: contract.ArchiveLocalOnly,
			RecordedAt: s.opts.Store.Now(), ClaimNotice: contract.AssessmentClaimNotice,
		}
		if err := assessments.Put(tx, out); err != nil {
			return err
		}
		if err := tx.Put(assessments.IdemBucket, idemKey, assessments.IdemEntry{AssessmentID: out.AssessmentID, Digest: digest}); err != nil {
			return err
		}
		data, _ := json.Marshal(map[string]any{"assessment_id": out.AssessmentID, "incident_id": out.IncidentID, "incident_revision": out.IncidentRevision, "verdict": out.Verdict, "principal": out.Principal})
		_, err = tx.AppendEvent(contract.Event{Type: contract.EventAssessmentRecorded, Target: req.Target, Subject: contract.Subject{Kind: "assessment", ID: out.AssessmentID}, Data: data})
		return err
	})
	return out, err
}

func (s *Server) getAssessment(c *Call) (any, error) {
	id := c.Param("assessment_id")
	if !contract.ValidID("as", id) {
		return nil, contract.Errorf(contract.ErrInvalidRequest, "malformed assessment id")
	}
	var out contract.Assessment
	err := s.view(c, func(tx *store.Tx, scope auth.Scope) error {
		a, found, err := assessments.Get(tx, id)
		if err != nil {
			return err
		}
		out = a
		if !found || !scope.CoversTarget(out.Target) {
			return notFound()
		}
		return nil
	})
	return out, err
}

func contextWithTimeout(r *http.Request, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), d)
}

// waitContext ends a long-poll at its timeout, client disconnect or server
// shutdown, whichever is first.
func (s *Server) waitContext(r *http.Request, d time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := contextWithTimeout(r, d)
	go func() {
		select {
		case <-s.closing:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func intersects(a, b []string) bool {
	for _, x := range a {
		if has(b, x) {
			return true
		}
	}
	return false
}
