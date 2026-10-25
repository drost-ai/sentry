package api

import (
	"strconv"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

// RegisterActions installs the action and recovery handlers.
func (s *Server) RegisterActions(svc *action.Service) {
	s.actions = svc
	s.SetGrantRevokedHook(func(tx *store.Tx, g contract.Grant) error { return svc.ReleaseForGrant(tx, g) })
	s.Handle("previewAction", func(c *Call) (any, error) {
		var req contract.PreviewRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		return svc.Preview(c.Principal, req)
	})
	s.Handle("createAction", func(c *Call) (any, error) {
		var req contract.ActionRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		return svc.Create(c.Principal, req)
	})
	s.Handle("listActions", func(c *Call) (any, error) {
		q := c.Request.URL.Query()
		target := q.Get("target")
		if !contract.ValidName(target) {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "target is required")
		}
		limit := 100
		if v := q.Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return nil, contract.Errorf(contract.ErrInvalidRequest, "limit must be a positive integer")
			}
			if n > contract.MaxQueryLimit {
				return nil, contract.Errorf(contract.ErrQueryTooLarge, "limit exceeds %d", contract.MaxQueryLimit)
			}
			limit = n
		}
		list, err := svc.List(c.Principal, target, q.Get("state"), limit)
		return contract.ActionList{Actions: list}, err
	})
	s.Handle("getAction", func(c *Call) (any, error) {
		if !contract.ValidID("ac", c.Param("action_id")) {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "malformed action id")
		}
		return svc.Get(c.Principal, c.Param("action_id"))
	})
	s.Handle("getActionEvents", func(c *Call) (any, error) {
		if !contract.ValidID("ac", c.Param("action_id")) {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "malformed action id")
		}
		events, err := svc.Events(c.Principal, c.Param("action_id"))
		return contract.ActionEventList{Events: events}, err
	})
	s.Handle("revokeAction", func(c *Call) (any, error) {
		var req contract.RevokeRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		if !contract.ValidID("ac", c.Param("action_id")) {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "malformed action id")
		}
		return svc.Revoke(c.Principal, c.Param("action_id"), req.Reason)
	})
	recovery := func(op string) Handler {
		return func(c *Call) (any, error) {
			var req contract.RecoveryRequest
			if err := c.DecodeJSON(&req); err != nil {
				return nil, err
			}
			switch op {
			case "stop":
				return svc.StopNewActions(c.Principal, req.Target, req.Reason)
			case "resume":
				return svc.ResumeActions(c.Principal, req.Target, req.Reason)
			case "revoke":
				return svc.RevokeControls(c.Principal, req.Target, req.Reason)
			default:
				if req.SetRevision == 0 {
					return nil, contract.Errorf(contract.ErrInvalidRequest, "set_revision is required")
				}
				return svc.RestorePolicySet(c.Principal, req.Target, req.SetRevision, req.Reason)
			}
		}
	}
	s.Handle("stopNewActions", recovery("stop"))
	s.Handle("resumeActions", recovery("resume"))
	s.Handle("revokeControls", recovery("revoke"))
	s.Handle("restorePolicySet", recovery("restore"))
}
