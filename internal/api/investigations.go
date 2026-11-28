package api

import (
	"encoding/json"
	"strconv"

	"github.com/drost-ai/sentry/internal/assessments"
	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/investigations"
	"github.com/drost-ai/sentry/internal/store"
)

// registerInvestigations installs the investigation record handlers.
//
// An investigation record is an agent's account of how it worked on an
// incident. It authorises nothing: recording one needs the capability to
// submit assessments, and the platform checks only what it can know (the
// incident, the assessment the record names, the limits). Its steps quote
// evidence, so reading them is an audited raw read; every other read
// returns the record without them.
func (s *Server) registerInvestigations() {
	s.Handle("submitInvestigation", s.submitInvestigation)
	s.Handle("listInvestigations", s.listInvestigations)
	s.Handle("getInvestigation", s.getInvestigation)
	s.Handle("accessInvestigation", s.accessInvestigation)
}

func (s *Server) submitInvestigation(c *Call) (any, error) {
	var req contract.InvestigationRequest
	if err := c.DecodeJSON(&req); err != nil {
		return nil, err
	}
	canonical, _ := json.Marshal(req)
	digest := s.opts.Store.MAC([]byte("investigation"), canonical)
	var out contract.Investigation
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
		var prior investigations.IdemEntry
		if found, err := tx.Get(investigations.IdemBucket, idemKey, &prior); err != nil {
			return err
		} else if found {
			if prior.Digest != digest {
				return contract.Errorf(contract.ErrIdempotencyConflict, "idempotency key was used with a different investigation")
			}
			out, _, err = investigations.Get(tx, prior.InvestigationID)
			return err
		}
		current, target, found, err := detect.CurrentRevision(tx, req.IncidentID)
		if err != nil {
			return err
		}
		if !found || target != req.Target {
			return contract.Errorf(contract.ErrCitationInvalid, "incident is not on this target")
		}
		// An investigation takes time: the incident may have moved on since
		// it began, so an earlier revision is accepted. One the incident
		// never had is not.
		if req.IncidentRevision > current {
			return contract.Errorf(contract.ErrCitationInvalid, "the incident has no revision %d (current is %d)", req.IncidentRevision, current).WithDetail("current_revision", strconv.Itoa(current))
		}
		if req.AssessmentID != "" {
			a, found, err := assessments.Get(tx, req.AssessmentID)
			if err != nil {
				return err
			}
			if !found || a.Target != req.Target || a.Principal != c.Principal.PrincipalID || a.IncidentID != req.IncidentID {
				return contract.Errorf(contract.ErrCitationInvalid, "assessment_id is not an assessment this principal recorded for the incident")
			}
		}
		n, err := investigations.Count(tx, req.IncidentID)
		if err != nil {
			return err
		}
		if n >= contract.MaxInvestigationsPerIncident {
			return contract.Errorf(contract.ErrConflict, "the incident already has %d investigation records, the most it keeps", n)
		}
		out = contract.Investigation{
			Format: contract.FormatInvestigation, InvestigationID: contract.NewID("iv"), Target: req.Target, Principal: c.Principal.PrincipalID,
			GrantID: grant.GrantID, GrantRevision: grant.Revision, IncidentID: req.IncidentID, IncidentRevision: req.IncidentRevision,
			StartedAt: req.StartedAt, FinishedAt: req.FinishedAt, Outcome: req.Outcome, Note: req.Note, AssessmentID: req.AssessmentID,
			Model: req.Model, ModelCalls: req.ModelCalls, ToolCalls: req.ToolCalls, StepCount: len(req.Steps), StepsOmitted: req.StepsOmitted, Steps: req.Steps,
			AgentName: req.AgentName, AgentVersion: req.AgentVersion, RecordedAt: s.opts.Store.Now(), ClaimNotice: contract.InvestigationClaimNotice,
		}
		if err := investigations.Put(tx, out); err != nil {
			return err
		}
		if err := tx.Put(investigations.IdemBucket, idemKey, investigations.IdemEntry{InvestigationID: out.InvestigationID, Digest: digest}); err != nil {
			return err
		}
		data, _ := json.Marshal(contract.InvestigationEventData{InvestigationID: out.InvestigationID, IncidentID: out.IncidentID, IncidentRevision: out.IncidentRevision,
			Outcome: out.Outcome, AssessmentID: out.AssessmentID, Principal: out.Principal})
		_, err = tx.AppendEvent(contract.Event{Type: contract.EventInvestigationRecorded, Target: req.Target, Subject: contract.Subject{Kind: "investigation", ID: out.InvestigationID}, Data: data})
		return err
	})
	return investigations.WithoutSteps(out), err
}

func (s *Server) listInvestigations(c *Call) (any, error) {
	out := contract.InvestigationList{}
	err := s.view(c, func(tx *store.Tx, scope auth.Scope) error {
		if err := s.incidentInScope(tx, scope, c.Param("incident_id")); err != nil {
			return err
		}
		var err error
		out.Investigations, err = investigations.ForIncident(tx, c.Param("incident_id"))
		return err
	})
	return out, err
}

func (s *Server) getInvestigation(c *Call) (any, error) {
	id := c.Param("investigation_id")
	if !contract.ValidID("iv", id) {
		return nil, contract.Errorf(contract.ErrInvalidRequest, "malformed investigation id")
	}
	var out contract.Investigation
	err := s.view(c, func(tx *store.Tx, scope auth.Scope) error {
		v, found, err := investigations.Get(tx, id)
		if err != nil {
			return err
		}
		if !found || !scope.CoversTarget(v.Target) {
			return notFound()
		}
		out = investigations.WithoutSteps(v)
		return nil
	})
	return out, err
}

// accessInvestigation returns a record with its steps. The steps quote
// requests and responses, so this is a raw read: it needs evidence.raw_read
// on the record's target, and it is audited whether it is allowed or
// denied.
func (s *Server) accessInvestigation(c *Call) (any, error) {
	var req contract.InvestigationAccessRequest
	if err := c.DecodeJSON(&req); err != nil {
		return nil, err
	}
	id := c.Param("investigation_id")
	if !contract.ValidID("iv", id) {
		return nil, contract.Errorf(contract.ErrInvalidRequest, "malformed investigation id")
	}
	var out contract.Investigation
	var denial error
	err := s.opts.Store.UpdateLane(catalog.LaneInteractive, func(tx *store.Tx) error {
		denial = nil
		scope, err := auth.LoadScope(tx, c.Principal, s.opts.Store.Now())
		if err != nil {
			return err
		}
		v, found, err := investigations.Get(tx, id)
		if err != nil {
			return err
		}
		if !found || !scope.CoversTarget(v.Target) {
			return notFound()
		}
		entry := contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "investigation.read", Target: v.Target, Subject: id, Outcome: "allowed", Reason: req.Reason}
		if _, err := scope.RequireCapability(v.Target, contract.CapRawRead); err != nil {
			denial = err
			entry.Outcome, entry.Code = "denied", string(contract.ErrRawReadNotGranted)
			return tx.Audit(entry)
		}
		seq, err := tx.AuditSeq(entry)
		if err != nil {
			return err
		}
		v.AccessAudit = "audit_" + strconv.FormatUint(seq, 10)
		out = v
		return nil
	})
	if err != nil {
		return nil, err
	}
	if denial != nil {
		return nil, denial
	}
	return out, nil
}
