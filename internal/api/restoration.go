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
// one restoration per target is active. Ending one returns a retirement the
// path executor enforces; coverage is restored only by the path's verified
// closure receipt (contract/restoration.go, EC-14 EL-05).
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
			generation := uint64(0)
			if err := tx.ForEach(bucketRestorations, target+"\x00", "", func(_ string, raw []byte) error {
				var r contract.EmergencyRestoration
				if json.Unmarshal(raw, &r) == nil {
					active = active || (r.EndedAt == nil && now.Before(r.ExpiresAt))
					generation = max(generation, r.Generation)
				}
				return nil
			}); err != nil {
				return err
			}
			if active {
				return contract.Errorf(contract.ErrConflict, "target %s already has an active emergency restoration", target)
			}
			out = contract.EmergencyRestoration{Format: contract.FormatEmergencyRestoration, RestorationID: contract.NewID("er"), Target: target, Generation: generation + 1,
				Gateways: req.Gateways, Reason: req.Reason, StartedAt: now, ExpiresAt: now.Add(time.Duration(req.DurationSeconds) * time.Second),
				StartedBy: c.Principal.PrincipalID, Coverage: "lost"}
			if err := tx.Put(bucketRestorations, target+"\x00"+store.TimeKey(now)+"\x00"+out.RestorationID, out); err != nil {
				return err
			}
			if err := coverageEvent(tx, out); err != nil {
				return err
			}
			out.Activation = contract.SignActivation(s.opts.ActivationKey, contract.ActivationClaims{Target: target, RestorationID: out.RestorationID, Generation: out.Generation, Gateways: out.Gateways, ExpiresAt: out.ExpiresAt})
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
		if s.opts.ActivationKey == nil {
			return nil, contract.Errorf(contract.ErrCapabilityUnavailable, "no emergency_key_file is configured on this platform")
		}
		var req contract.EndRestorationRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		var out contract.EmergencyRestoration
		err := s.opts.Store.Update(func(tx *store.Tx) error {
			key, r, err := findRestoration(tx, c.Param("target"), c.Param("restoration_id"))
			if err != nil {
				return err
			}
			if r.EndedAt != nil {
				return contract.Errorf(contract.ErrConflict, "restoration already ended")
			}
			// The operator's request: the path is not known to be closed
			// until its executor confirms (closure).
			now := time.Now().UTC()
			r.EndedAt, r.EndedBy, r.EndReason = &now, c.Principal.PrincipalID, req.Reason
			if r.Coverage == "lost" {
				r.Coverage = "closure_pending"
			}
			if err := tx.Put(bucketRestorations, key, r); err != nil {
				return err
			}
			out = r
			out.Retirement = contract.SignRetirement(s.opts.ActivationKey, contract.RetirementClaims{Target: r.Target, RestorationID: r.RestorationID, Generation: r.Generation, RetiredAt: now})
			return coverageEvent(tx, r)
		})
		return out, err
	})
	s.Handle("confirmRestorationClosure", func(c *Call) (any, error) {
		if s.opts.ActivationKey == nil {
			return nil, contract.Errorf(contract.ErrCapabilityUnavailable, "no emergency_key_file is configured on this platform")
		}
		var req contract.ConfirmClosureRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		claims, err := contract.OpenClosure(s.opts.ActivationKey, req.Receipt)
		if err != nil {
			return nil, contract.Errorf(contract.ErrInvalidRequest, "closure receipt: %s", err.Error())
		}
		var out contract.EmergencyRestoration
		err = s.opts.Store.Update(func(tx *store.Tx) error {
			key, r, err := findRestoration(tx, c.Param("target"), c.Param("restoration_id"))
			if err != nil {
				return err
			}
			switch {
			case claims.Target != r.Target || claims.RestorationID != r.RestorationID || claims.Generation != r.Generation || r.Generation == 0:
				return contract.Errorf(contract.ErrInvalidRequest, "the closure receipt is for another restoration")
			case claims.Cause != "retired" && claims.Cause != "deactivated" && claims.Cause != "expired":
				return contract.Errorf(contract.ErrInvalidRequest, "the closure receipt names an unknown cause")
			case claims.ConnectionsClosed < 0:
				return contract.Errorf(contract.ErrInvalidRequest, "the closure receipt is malformed")
			case r.Closure != nil:
				if r.Closure.Cause == claims.Cause && r.Closure.ClosedAt.Equal(claims.ClosedAt) {
					out = r
					return nil // the same receipt again
				}
				return contract.Errorf(contract.ErrConflict, "restoration closure already confirmed")
			}
			now := time.Now().UTC()
			if r.EndedAt == nil {
				// The path closed before the platform was told (a local
				// deactivation or the activation's expiry).
				r.EndedAt, r.EndedBy, r.EndReason = &now, c.Principal.PrincipalID, "path executor reported closure: "+claims.Cause
			}
			r.Closure = &contract.RestorationClosure{Cause: claims.Cause, ClosedAt: claims.ClosedAt.UTC(), ConfirmedAt: now, ConfirmedBy: c.Principal.PrincipalID, ConnectionsClosed: claims.ConnectionsClosed}
			r.Coverage = "restored"
			if err := tx.Put(bucketRestorations, key, r); err != nil {
				return err
			}
			out = r
			return coverageEvent(tx, r)
		})
		return out, err
	})
}

// findRestoration returns a target's restoration and its key.
func findRestoration(tx *store.Tx, target, id string) (string, contract.EmergencyRestoration, error) {
	var out contract.EmergencyRestoration
	if !contract.ValidID("er", id) {
		return "", out, contract.Errorf(contract.ErrInvalidRequest, "malformed restoration id")
	}
	key := ""
	if err := tx.ForEach(bucketRestorations, target+"\x00", "", func(k string, raw []byte) error {
		var r contract.EmergencyRestoration
		if json.Unmarshal(raw, &r) == nil && r.RestorationID == id {
			key, out = k, r
			return store.ErrStop
		}
		return nil
	}); err != nil {
		return "", out, err
	}
	if key == "" {
		return "", out, contract.Errorf(contract.ErrNotFound, "restoration not found on this target")
	}
	return key, out, nil
}

// coverageEvent journals a coverage change for a restoration.
func coverageEvent(tx *store.Tx, r contract.EmergencyRestoration) error {
	data, _ := json.Marshal(map[string]any{"restoration_id": r.RestorationID, "generation": r.Generation, "coverage": r.Coverage, "gateways": r.Gateways,
		"reason": r.Reason, "started_at": r.StartedAt, "expires_at": r.ExpiresAt, "ended_at": r.EndedAt, "closure": r.Closure})
	_, err := tx.AppendEvent(contract.Event{Type: contract.EventCoverageChanged, Target: r.Target, Subject: contract.Subject{Kind: "coverage", ID: r.RestorationID}, Data: data})
	return err
}
