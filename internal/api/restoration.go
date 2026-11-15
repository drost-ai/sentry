package api

import (
	"encoding/json"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

const (
	bucketRestorations    = "emergency_restorations"
	bucketRestorationKeys = "emergency_restoration_keys"
)

// restorationKey binds an idempotency key (per target) to the restoration
// it created and a keyed digest of the request.
type restorationKey struct {
	RestorationID string `json:"restoration_id"`
	Digest        string `json:"digest"`
}

// registerRestorations serves operator emergency restorations: the
// platform authorizes a pre-staged path around failed gateways, records the
// coverage loss (a restoration record and a coverage.changed event, outside
// the failed gateways), and signs an activation the path verifies. At most
// one restoration per target is active. Ending one returns a retirement the
// path executor enforces; coverage is restored only by the path's verified
// closure receipt (contract/restoration.go, EC-14 EL-05).
//
// Every operation can be repeated after a lost response (EC-14 EL2-02):
// create is idempotent by its key, end of an ended restoration returns the
// same retirement, and reissue returns the current token. A repetition
// writes an audit entry and nothing else: no second coverage event, no new
// generation, no later expiry.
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
		digest := s.opts.Store.MAC([]byte("emergency-restoration-request"), mustJSON(struct {
			Gateways        []string `json:"gateways"`
			Reason          string   `json:"reason"`
			DurationSeconds int      `json:"duration_seconds"`
		}{req.Gateways, req.Reason, req.DurationSeconds}))
		var out contract.EmergencyRestoration
		err := s.opts.Store.Update(func(tx *store.Tx) error {
			now := time.Now().UTC()
			idem := target + "\x00" + req.IdempotencyKey
			var prior restorationKey
			found, err := tx.Get(bucketRestorationKeys, idem, &prior)
			if err != nil {
				return err
			}
			if found {
				if prior.Digest != digest {
					return contract.Errorf(contract.ErrIdempotencyConflict, "idempotency key was used with a different restoration request").WithDetail("restoration_id", prior.RestorationID)
				}
				// A repeated request: the same restoration, and its
				// activation only while it is still active.
				if _, out, err = findRestoration(tx, target, prior.RestorationID); err != nil {
					return err
				}
				if out.EndedAt == nil && now.Before(out.ExpiresAt) {
					out.Activation = s.activation(out)
				}
				return tx.Audit(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "restoration.start_replayed", Target: target, Subject: out.RestorationID, Outcome: "allowed"})
			}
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
			if err := tx.Put(bucketRestorationKeys, idem, restorationKey{RestorationID: out.RestorationID, Digest: digest}); err != nil {
				return err
			}
			out.Activation = s.activation(out)
			return tx.Audit(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "restoration.start", Target: target, Subject: out.RestorationID, Outcome: "allowed"})
		})
		return out, err
	})
	s.Handle("listRestorations", func(c *Call) (any, error) {
		out := contract.EmergencyRestorationList{Restorations: []contract.EmergencyRestoration{}}
		err := s.opts.Store.View(func(tx *store.Tx) error {
			// A read is run again on a fresh snapshot if a group slot it had
			// not read yet was retired under it (Store.View): start over.
			out.Restorations = out.Restorations[:0]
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
				// Ended already (an earlier end whose response was lost, or
				// a closure the path reported first): the retirement of the
				// same generation, and nothing else changes.
				out = r
				out.Retirement = s.retirement(r)
				return tx.Audit(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "restoration.end_replayed", Target: r.Target, Subject: r.RestorationID, Outcome: "allowed"})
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
			out.Retirement = s.retirement(r)
			if err := tx.Audit(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "restoration.end", Target: r.Target, Subject: r.RestorationID, Outcome: "allowed"}); err != nil {
				return err
			}
			return coverageEvent(tx, r)
		})
		return out, err
	})
	s.Handle("reissueRestorationToken", func(c *Call) (any, error) {
		if s.opts.ActivationKey == nil {
			return nil, contract.Errorf(contract.ErrCapabilityUnavailable, "no emergency_key_file is configured on this platform")
		}
		var req contract.ReissueRestorationRequest
		if err := c.DecodeJSON(&req); err != nil {
			return nil, err
		}
		var out contract.EmergencyRestoration
		err := s.opts.Store.Update(func(tx *store.Tx) error {
			_, r, err := findRestoration(tx, c.Param("target"), c.Param("restoration_id"))
			if err != nil {
				return err
			}
			out = r
			switch {
			case r.EndedAt != nil:
				out.Retirement = s.retirement(r)
			case time.Now().Before(r.ExpiresAt):
				out.Activation = s.activation(r)
			default:
				return contract.Errorf(contract.ErrConflict, "restoration expired without being ended; end it to obtain its retirement")
			}
			return tx.Audit(contract.AuditEntry{Principal: c.Principal.PrincipalID, Operation: "restoration.reissue", Target: r.Target, Subject: r.RestorationID, Outcome: "allowed", Reason: req.Reason})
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

// activation is r's activation, derived from the stored record: the same
// token every time it is derived.
func (s *Server) activation(r contract.EmergencyRestoration) string {
	return contract.SignActivation(s.opts.ActivationKey, contract.ActivationClaims{Target: r.Target, RestorationID: r.RestorationID, Generation: r.Generation, Gateways: r.Gateways, ExpiresAt: r.ExpiresAt})
}

// retirement is the retirement of an ended restoration, retired when it
// ended.
func (s *Server) retirement(r contract.EmergencyRestoration) string {
	return contract.SignRetirement(s.opts.ActivationKey, contract.RetirementClaims{Target: r.Target, RestorationID: r.RestorationID, Generation: r.Generation, RetiredAt: *r.EndedAt})
}

func mustJSON(v any) []byte {
	data, _ := json.Marshal(v)
	return data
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

// FenceRestorations fences, in a restored catalog, every emergency
// restoration that was active or awaiting closure at the snapshot: it is
// ended (its retirement is what the path needs), its activation is never
// returned again and it cannot be reissued. It returns how many were
// fenced.
func FenceRestorations(tx *store.Tx, restoreID string) (int, error) {
	type item struct {
		key string
		r   contract.EmergencyRestoration
	}
	var items []item
	if err := tx.ForEach(bucketRestorations, "", "", func(k string, raw []byte) error {
		var r contract.EmergencyRestoration
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		if r.EndedAt == nil || r.Coverage == "closure_pending" {
			items = append(items, item{k, r})
		}
		return nil
	}); err != nil {
		return 0, err
	}
	now := tx.Store().Now()
	for _, it := range items {
		r := it.r
		if r.EndedAt == nil {
			r.EndedAt, r.EndReason = &now, "fenced by restore "+restoreID+": an activation from before the restore point is never valid again"
			r.Coverage = "closure_pending"
		}
		r.Activation = ""
		if err := tx.Put(bucketRestorations, it.key, r); err != nil {
			return 0, err
		}
	}
	return len(items), nil
}
