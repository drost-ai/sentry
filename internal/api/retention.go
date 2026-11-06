package api

import (
	"github.com/drost-ai/sentry/internal/contract"
	"time"
)

// RetentionService administers retention policies and holds (E03 SC-10).
// Its routes are separate from raw reads and agent actions: custodians
// plan and apply policies; holds need evidence.hold.
type RetentionService interface {
	ScopeFor(p contract.Principal, target string) (contract.RetentionScope, error)
	Plan(p contract.Principal, req contract.RetentionPlanRequest) (contract.RetentionPlan, error)
	PlanByID(p contract.Principal, id string) (contract.RetentionPlan, error)
	Apply(p contract.Principal, target string, req contract.ApplyRetentionRequest) (contract.RetentionPolicy, error)
	Policy(p contract.Principal, target string) (contract.RetentionPolicy, error)
	PlaceHold(p contract.Principal, req contract.HoldRequest) (contract.Hold, error)
	GetHold(p contract.Principal, id string) (contract.Hold, error)
	ReleaseHold(p contract.Principal, id string, req contract.ReleaseHoldRequest) (contract.Hold, error)
}

// RegisterRetention installs the retention and hold routes.
func (s *Server) RegisterRetention(svc RetentionService) {
	s.Handle("planRetention", func(c *Call) (any, error) {
		var req contract.RetentionPlanRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		return svc.Plan(c.Principal, req)
	})
	s.Handle("getRetentionScope", func(c *Call) (any, error) {
		target := c.Request.URL.Query().Get("target")
		if target == "" {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "target is required")
		}
		return svc.ScopeFor(c.Principal, target)
	})
	s.Handle("getRetentionPlan", func(c *Call) (any, error) { return svc.PlanByID(c.Principal, c.Param("plan_id")) })
	s.Handle("applyRetention", func(c *Call) (any, error) {
		var req contract.ApplyRetentionRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		return svc.Apply(c.Principal, c.Param("target"), req)
	})
	s.Handle("getRetentionPolicy", func(c *Call) (any, error) { return svc.Policy(c.Principal, c.Param("target")) })
	s.Handle("placeHold", func(c *Call) (any, error) {
		var req contract.HoldRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		return svc.PlaceHold(c.Principal, req)
	})
	s.Handle("getHold", func(c *Call) (any, error) { return svc.GetHold(c.Principal, c.Param("hold_id")) })
	s.Handle("releaseHold", func(c *Call) (any, error) {
		var req contract.ReleaseHoldRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		return svc.ReleaseHold(c.Principal, c.Param("hold_id"), req)
	})
}

// MetadataService reads bounded deletion provenance; it exposes no raw data.
type MetadataService interface {
	Horizon() (time.Time, bool)
	History(contract.Principal, contract.MetadataHistoryQuery) (contract.MetadataHistory, error)
}

func (s *Server) RegisterMetadata(svc MetadataService) {
	s.metadataHistory = svc
	s.Handle("queryMetadataHistory", func(c *Call) (any, error) {
		var q contract.MetadataHistoryQuery
		if err := c.DecodeJSON(&q); err != nil {
			return nil, err
		}
		return svc.History(c.Principal, q)
	})
}

func (s *Server) evidenceNotFound() error {
	if s.opts.Store.GroupRetention() != nil {
		// An opaque ID carries no group or clock. Once its lookup data is
		// gone, no exact prior-existence or observed-time cutoff can be given.
		return contract.Errorf(contract.ErrNotFound, "evidence not found within retained history available to this caller").WithDetail("history_horizon_basis", "grouped_retained_history")
	}
	if s.metadataHistory != nil {
		if cutoff, ok := s.metadataHistory.Horizon(); ok {
			return contract.Errorf(contract.ErrNotFound, "evidence not found within retained history available to this caller").WithDetail("history_horizon", cutoff.UTC().Format(time.RFC3339Nano)).WithDetail("history_horizon_basis", "derived_expired_at")
		}
	}
	return notFound()
}
