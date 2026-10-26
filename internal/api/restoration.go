package api

import (
	"encoding/json"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

const bucketRestorations = "emergency_restorations"

// registerRestorations serves operator emergency restorations: the
// platform authorizes a pre-staged path around failed gateways, records the
// coverage loss (a restoration record and a coverage.changed event, outside
// the failed gateways), and signs an activation the path verifies. At most
// one restoration per target is active.
func (s *Server) registerRestorations() {
	s.Handle("createRestoration", func(c *Call) (any, error) {
		if err := contract.RequireCapability("deployment.emergency_restoration"); err != nil {
			return nil, err
		}
		if s.opts.ActivationKey == nil {
			return nil, contract.Errorf(contract.ErrCapabilityUnavailable, "no emergency_key_file is configured on this platform")
		}
		var req contract.EmergencyRestorationRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		target := c.Param("target")
		var out contract.EmergencyRestoration
		err := s.opts.Store.Update(func(tx *store.Tx) error {
			now := time.Now().UTC()
			m, err := action.Membership(tx, target)
			if err != nil {
				return err
			}
			known := map[string]bool{}
			for _, g := range m.Gateways {
				known[g.Name] = true
			}
			for _, g := range req.Gateways {
				if len(m.Gateways) > 0 && !known[g] {
					return contract.Errorf(contract.ErrInvalidRequest, "gateway %s is not in the target's membership", g)
				}
			}
			active := false
			if err := tx.ForEach(bucketRestorations, target+"\x00", "", func(_ string, raw []byte) error {
				var r contract.EmergencyRestoration
				if json.Unmarshal(raw, &r) == nil && r.EndedAt == nil && now.Before(r.ExpiresAt) {
					active = true
				}
				return nil
			}); err != nil {
				return err
			}
			if active {
				return contract.Errorf(contract.ErrConflict, "target %s already has an active emergency restoration", target)
			}
			out = contract.EmergencyRestoration{Format: contract.FormatEmergencyRestoration, RestorationID: contract.NewID("er"), Target: target,
				Gateways: req.Gateways, Reason: req.Reason, StartedAt: now, ExpiresAt: now.Add(time.Duration(req.DurationSeconds) * time.Second),
				StartedBy: c.Principal.PrincipalID, Coverage: "lost"}
			if err := tx.Put(bucketRestorations, target+"\x00"+store.TimeKey(now)+"\x00"+out.RestorationID, out); err != nil {
				return err
			}
			if err := coverageEvent(tx, out); err != nil {
				return err
			}
			out.Activation = contract.SignActivation(s.opts.ActivationKey, contract.ActivationClaims{Target: target, RestorationID: out.RestorationID, Gateways: out.Gateways, ExpiresAt: out.ExpiresAt})
			return nil
		})
		return out, err
	})
	s.Handle("listRestorations", func(c *Call) (any, error) {
		out := contract.EmergencyRestorationList{Restorations: []contract.EmergencyRestoration{}}
		err := s.opts.Store.View(func(tx *store.Tx) error {
			return tx.ForEachReverse(bucketRestorations, c.Param("target")+"\x00", func(_ string, raw []byte) error {
				var r contract.EmergencyRestoration
				if err := json.Unmarshal(raw, &r); err != nil {
					return err
				}
				if len(out.Restorations) == 100 {
					return store.ErrStop
				}
				out.Restorations = append(out.Restorations, r)
				return nil
			})
		})
		return out, err
	})
	s.Handle("endRestoration", func(c *Call) (any, error) {
		var req contract.EndRestorationRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		target, id := c.Param("target"), c.Param("restoration_id")
		if !contract.ValidID("er", id) {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "malformed restoration id")
		}
		var out contract.EmergencyRestoration
		err := s.opts.Store.Update(func(tx *store.Tx) error {
			key := ""
			if err := tx.ForEach(bucketRestorations, target+"\x00", "", func(k string, raw []byte) error {
				var r contract.EmergencyRestoration
				if json.Unmarshal(raw, &r) == nil && r.RestorationID == id {
					key, out = k, r
					return store.ErrStop
				}
				return nil
			}); err != nil {
				return err
			}
			if key == "" {
				return contract.Errorf(contract.ErrNotFound, "restoration not found on this target")
			}
			if out.EndedAt != nil {
				return contract.Errorf(contract.ErrConflict, "restoration already ended")
			}
			now := time.Now().UTC()
			out.EndedAt, out.EndedBy, out.EndReason, out.Coverage = &now, c.Principal.PrincipalID, req.Reason, "restored"
			if err := tx.Put(bucketRestorations, key, out); err != nil {
				return err
			}
			return coverageEvent(tx, out)
		})
		return out, err
	})
}

// coverageEvent journals a coverage change for a restoration.
func coverageEvent(tx *store.Tx, r contract.EmergencyRestoration) error {
	data, _ := json.Marshal(map[string]any{"restoration_id": r.RestorationID, "coverage": r.Coverage, "gateways": r.Gateways,
		"reason": r.Reason, "started_at": r.StartedAt, "expires_at": r.ExpiresAt, "ended_at": r.EndedAt})
	_, err := tx.AppendEvent(contract.Event{Type: contract.EventCoverageChanged, Target: r.Target, Subject: contract.Subject{Kind: "coverage", ID: r.RestorationID}, Data: data})
	return err
}
