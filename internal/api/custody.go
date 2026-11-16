package api

import (
	"errors"
	"strconv"

	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// CustodySource reads archive custody for the custody routes (E03). It is
// nil only when the platform has never had an archive, so every record is
// local_only.
type CustodySource interface {
	// Custody returns a record's archive assurance and appended history.
	Custody(tx *store.Tx, evidenceID string) (archive contract.CustodyArchive, history []contract.CustodyRevision, found bool, err error)
	// Exceptions lists records of target in state (overdue or
	// confirmed_lost) after the page token.
	Exceptions(tx *store.Tx, target, state, after string, limit int) (ids []string, next string, err error)
}

const maxCustodyHistory = 256

// custodyStatus assembles a record's four custody facts.
func (s *Server) custodyStatus(tx *store.Tx, obs contract.Observation) (contract.CustodyStatus, error) {
	out := contract.CustodyStatus{Format: contract.FormatCustodyStatus, EvidenceID: obs.EvidenceID, Target: obs.Target, Identity: obs.Identity, Capture: obs.Completeness,
		Durability: obs.Durability, Domain: s.opts.Store.DurabilityDomain(), Archive: contract.CustodyArchive{State: obs.Durability.Archive}, History: []contract.CustodyRevision{},
		ReportedAt: s.opts.Store.Now()}
	if s.opts.Custody != nil {
		a, history, found, err := s.opts.Custody.Custody(tx, obs.EvidenceID)
		if err != nil {
			return out, err
		}
		if found {
			if len(history) > maxCustodyHistory {
				history = history[len(history)-maxCustodyHistory:]
			}
			out.Archive, out.History = a, history
		}
	}
	present, evictedAt, err := tx.LocalCopy(obs.EvidenceID)
	if err != nil {
		return out, err
	}
	out.Availability = contract.CustodyAvailability{State: contract.AvailabilityMissing, Sources: []string{}, LocalCopy: present, LocalEvictedAt: evictedAt}
	if present {
		out.Availability.Sources = append(out.Availability.Sources, contract.SourceLocal)
	}
	if out.Archive.State == contract.ArchiveCommitted && out.Archive.VersionID != "" {
		out.Availability.Sources = append(out.Availability.Sources, contract.SourceArchive)
	}
	if len(out.Availability.Sources) > 0 {
		out.Availability.State = contract.AvailabilityAvailable
	}
	if tomb, err := tx.RecordTombstone(obs.EvidenceID); err != nil {
		return out, err
	} else if tomb != nil {
		out.Availability = contract.CustodyAvailability{State: contract.AvailabilityExpired, Sources: []string{}, ExpiredAt: tomb.RawExpiredAt}
	}
	if s.opts.Preserved != nil && s.opts.Preserved(tx, obs.EvidenceID) {
		out.Availability.Sources = append(out.Availability.Sources, contract.SourcePreserved)
		out.Availability.State = contract.AvailabilityAvailable
	}
	return out, nil
}

func (s *Server) getCustody(c *Call) (any, error) {
	var out contract.CustodyStatus
	err := s.view(c, func(tx *store.Tx, scope auth.Scope) error {
		obs, err := s.scopedObservation(tx, scope, c.Param("evidence_id"))
		var apiErr *contract.APIError
		if errors.As(err, &apiErr) && apiErr.Code == contract.ErrSensorEvidence {
			// Custody is format-independent: a sensor record's four facts
			// come from the same catalog entry.
			so, serr := s.scopedSensorObservation(tx, scope, c.Param("evidence_id"))
			if serr != nil {
				return serr
			}
			obs, err = contract.Observation{EvidenceID: so.EvidenceID, Target: so.Target, Identity: so.Identity, Completeness: so.Completeness, Durability: so.Durability}, nil
		}
		if err != nil {
			return err
		}
		out, err = s.custodyStatus(tx, obs)
		return err
	})
	return out, err
}

func (s *Server) listCustody(c *Call) (any, error) {
	q := c.Request.URL.Query()
	target, state, after := q.Get("target"), q.Get("state"), q.Get("after")
	if state != contract.ArchiveOverdue && state != contract.ArchiveLost {
		return nil, contract.Errorf(contract.ErrInvalidRequest, "state must be overdue or confirmed_lost")
	}
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "limit must be a positive integer")
		}
		if n > 200 {
			return nil, contract.Errorf(contract.ErrQueryTooLarge, "limit exceeds 200")
		}
		limit = n
	}
	page := contract.CustodyPage{Records: []contract.CustodyStatus{}}
	err := s.view(c, func(tx *store.Tx, scope auth.Scope) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		page.Records = page.Records[:0]
		if err := scope.RequireTarget(target); err != nil {
			return err
		}
		if s.opts.Custody == nil {
			return nil
		}
		ids, next, err := s.opts.Custody.Exceptions(tx, target, state, after, limit)
		if errors.Is(err, store.ErrBadPageToken) {
			return contract.Errorf(contract.ErrInvalidRequest, "invalid page token")
		}
		if err != nil {
			return err
		}
		for _, id := range ids {
			obs, found, err := tx.Observation(id)
			if err != nil {
				return err
			}
			if !found {
				continue
			}
			st, err := s.custodyStatus(tx, obs)
			if err != nil {
				return err
			}
			page.Records = append(page.Records, st)
		}
		page.Next = next
		return nil
	})
	return page, err
}

// rawSource is where a raw read of a record will be served from.
func (s *Server) rawSource(tx *store.Tx, evidenceID string) (string, error) {
	present, evictedAt, err := tx.LocalCopy(evidenceID)
	if err != nil || present {
		return contract.SourceLocal, err
	}
	if tomb, err := tx.RecordTombstone(evidenceID); err != nil {
		return "", err
	} else if tomb != nil {
		if s.opts.Preserved != nil && s.opts.Preserved(tx, evidenceID) {
			return contract.SourcePreserved, nil
		}
		return contract.SourceLocal, nil
	}
	if evictedAt == nil {
		return contract.SourceLocal, nil
	}
	return contract.SourceArchive, nil
}

// retrievalError maps a raw-read failure to its public code
// (docs/e03-custody-contract.md section 8.5).
func retrievalError(err error) error {
	var apiErr *contract.APIError
	switch {
	case errors.As(err, &apiErr):
		return err
	case errors.Is(err, store.ErrExpired):
		return contract.Errorf(contract.ErrEvidenceExpired, "the evidence expired under retention")
	case errors.Is(err, store.ErrCopyMissing), errors.Is(err, store.ErrEvicted):
		return contract.Errorf(contract.ErrEvidenceMissing, "the required copy of the evidence is missing")
	case errors.Is(err, store.ErrIntegrity):
		return contract.Errorf(contract.ErrEvidenceIntegrity, "stored evidence failed integrity verification")
	case errors.Is(err, store.ErrKeyUnavailable):
		return contract.Errorf(contract.ErrKeyUnavailable, "the evidence's payload key is unavailable")
	case errors.Is(err, store.ErrArchiveUnavailable):
		return contract.Errorf(contract.ErrArchiveUnavailable, "the archive is temporarily unreachable and no local copy remains")
	}
	return err
}

// auditFailure records a raw read that was allowed but failed.
func (s *Server) auditFailure(c *Call, target, evidenceID, source string, err error, reason string) {
	code := contract.ErrInternal
	var apiErr *contract.APIError
	if errors.As(retrievalError(err), &apiErr) {
		code = apiErr.Code
	}
	s.opts.Store.UpdateLane(catalog.LaneInteractive, func(tx *store.Tx) error {
		return tx.Audit(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "evidence.raw_read", Target: target, Subject: evidenceID, Outcome: "failed", Code: string(code), Source: source, Reason: reason})
	})
}
