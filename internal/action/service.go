package action

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/features"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/targets"
)

const (
	bucketActions     = "actions"
	bucketEvents      = "action_events"
	bucketIdem        = "action_idempotency"
	bucketByTarget    = "action_by_target"
	bucketActive      = "action_active"
	bucketRate        = "action_rate"
	bucketPolicies    = "policies"
	bucketPolicyRevs  = "policy_revisions"
	bucketSets        = "policy_sets"
	bucketSetHistory  = "policy_set_history"
	bucketFlags       = "target_action_flags"
	bucketPreviews    = "impact_previews"
	bucketRemovals    = "action_removals"
	bucketMigrations  = "action_migrations"
	bucketBodyPreview = "body_preview_rate"
	defaultDenyStatus = 403
)

type actionRecord struct {
	contract.Action
	EventSeq      int     `json:"event_seq"`
	ImpactCharged float64 `json:"impact_charged"`
	// RemovalSet is the first desired-set revision that excludes this
	// control after it moved to revoking. Only an executor acknowledgment
	// of that revision or a later one can confirm the removal.
	RemovalSet uint64 `json:"removal_set_revision,omitempty"`
	// SealedRequest holds the client's request (predicate literals, reason,
	// citations) under authenticated encryption bound to the action ID. The
	// stored record carries no plaintext request.
	SealedRequest []byte `json:"sealed_request,omitempty"`
}

type policyHead struct {
	PolicyID string `json:"policy_id"`
	Revision int    `json:"revision"`
	ActionID string `json:"action_id"`
	Owner    string `json:"owner"`
	Target   string `json:"target"`
}

type setState struct {
	Revision  uint64    `json:"revision"`
	UpdatedAt time.Time `json:"updated_at"`
	// Acked is the newest revision any executor of the target acknowledged.
	Acked uint64 `json:"acked_revision,omitempty"`
}

type setSnapshot struct {
	Revision uint64           `json:"revision"`
	At       time.Time        `json:"at"`
	Policies []snapshotPolicy `json:"policies"`
	// Effect is the revision's effective-policy digest (contract.EffectDigest).
	Effect string `json:"effect,omitempty"`
}

type snapshotPolicy struct {
	PolicyID string `json:"policy_id"`
	Revision int    `json:"revision"`
	ActionID string `json:"action_id"`
}

type targetFlags struct {
	Suspended bool      `json:"suspended"`
	Reason    string    `json:"reason"`
	At        time.Time `json:"at"`
}

type storedPreview struct {
	contract.ImpactPreview
	Principal string `json:"principal"`
}

type idemEntry struct {
	ActionID string `json:"action_id"`
	Digest   string `json:"digest"`
}

// Service is the action ledger and authorization service.
type Service struct {
	store      *store.Store
	log        *slog.Logger
	backfilled atomic.Bool
	grantSweep atomic.Int64 // unix nanos of the last committed expiry sweep
	// SetChanged is called (outside transactions) when a target's desired
	// policy set changed, to wake executors.
	SetChanged func(target string)
	shapesMu   sync.RWMutex
	shapes     map[string]contract.RouteShapeSnapshot
}

// New creates the service.
func New(st *store.Store, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{store: st, log: log}
}

func (s *Service) now() time.Time { return s.store.Now() }

// changed collects targets whose set changed in a transaction.
type changed map[string]bool

func (s *Service) notify(c changed) {
	if s.SetChanged == nil {
		return
	}
	for t := range c {
		s.SetChanged(t)
	}
}

// Sealing contexts bind ciphertext to the record it belongs to, so a value
// moved to another record fails authentication.
func requestContext(actionID string) string { return "action-request/" + actionID }

func policyContext(policyID string, revision int) string {
	return fmt.Sprintf("gateway-policy/%s/%d", policyID, revision)
}

// maxSealedRecord bounds a sealed request or policy when opened.
const maxSealedRecord = 1 << 20

func getAction(tx *store.Tx, id string) (*actionRecord, error) {
	var rec actionRecord
	found, err := tx.Get(bucketActions, id, &rec)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	if rec.Request != nil {
		// Only the one-time catalog upgrade reads the legacy form.
		return nil, fmt.Errorf("action %s holds a plaintext request; the catalog was not upgraded", id)
	}
	if err := openRequest(tx, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// openRequest decodes rec's sealed request into rec.Request.
func openRequest(tx *store.Tx, rec *actionRecord) error {
	if rec.SealedRequest == nil {
		return nil
	}
	data, err := tx.OpenValue(requestContext(rec.ActionID), rec.SealedRequest, maxSealedRecord)
	if err != nil {
		return fmt.Errorf("action %s request failed authentication: %w", rec.ActionID, err)
	}
	var req contract.ActionRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return err
	}
	rec.Request = &req
	return nil
}

// putAction stores rec with its request sealed. A request never changes
// after creation, so it is sealed once and the ciphertext reused.
func putAction(tx *store.Tx, rec *actionRecord) error {
	stored := *rec
	if rec.Request != nil {
		if rec.SealedRequest == nil {
			data, err := json.Marshal(rec.Request)
			if err != nil {
				return err
			}
			if rec.SealedRequest, err = tx.SealValue(requestContext(rec.ActionID), data); err != nil {
				return err
			}
		}
		stored.SealedRequest, stored.Request = rec.SealedRequest, nil
	}
	if rec.Request != nil {
		if err := tx.ProtectEvidence("action", rec.ActionID, rec.Target, rec.Request.Citations.EvidenceIDs); err != nil {
			return err
		}
	}
	if contract.IsActiveState(rec.State) && rec.Request != nil {
		if err := features.SetHandleOwner(tx, "action/"+rec.ActionID, rec.Target, features.PredicateHandles(rec.Request.Predicate())); err != nil {
			return err
		}
	} else if err := features.ReleaseHandleOwner(tx, "action/"+rec.ActionID); err != nil {
		return err
	}
	if err := tx.Put(bucketActions, rec.ActionID, &stored); err != nil {
		return err
	}
	key := rec.Target + "\x00" + rec.ActionID
	if contract.IsActiveState(rec.State) {
		return tx.PutRaw(bucketActive, key, nil)
	}
	return tx.Delete(bucketActive, key)
}

// transition appends an event and moves rec to state to.
func (s *Service) transition(tx *store.Tx, rec *actionRecord, to, actor, reason string) error {
	from := rec.State
	if from != "" && !contract.CanTransition(from, to) {
		return contract.Errorf(contract.ErrActionState, "action %s cannot move from %s to %s", rec.ActionID, from, to)
	}
	now := s.now()
	rec.State = to
	rec.EventSeq++
	if len(reason) > 512 {
		reason = reason[:512]
	}
	ev := contract.ActionEvent{ActionID: rec.ActionID, Sequence: rec.EventSeq, From: from, To: to, Actor: actor, Reason: reason, RecordedAt: now}
	if err := tx.Put(bucketEvents, fmt.Sprintf("%s\x00%08d", rec.ActionID, rec.EventSeq), ev); err != nil {
		return err
	}
	switch {
	case to == contract.StateAuthorized && rec.Rollout == nil:
		m, err := Membership(tx, rec.Target)
		if err != nil {
			return err
		}
		rec.Rollout = newRollout(m)
	case to == contract.StateRevoking && rec.Rollout != nil && rec.Rollout.Mode == contract.RolloutMembership:
		for i := range rec.Rollout.Executors {
			if rec.Rollout.Executors[i].State != contract.ExecRemoved {
				rec.Rollout.Executors[i].State = contract.ExecRemovalPending
			}
		}
		count(rec.Rollout)
	}
	if contract.IsTerminalState(to) || to == contract.StateRevoking {
		if rec.EndedAt == nil && contract.IsTerminalState(to) {
			rec.EndedAt = &now
		}
		if reason != "" && rec.EndReason == "" {
			rec.EndReason = reason
		}
	}
	if err := putAction(tx, rec); err != nil {
		return err
	}
	// Controls awaiting confirmed removal are indexed per target; bumpSet
	// stamps their removal revision and Ack consumes the index.
	removal := rec.Target + "\x00" + rec.ActionID
	if to == contract.StateRevoking {
		if err := tx.PutRaw(bucketRemovals, removal, nil); err != nil {
			return err
		}
	} else if from == contract.StateRevoking {
		if err := tx.Delete(bucketRemovals, removal); err != nil {
			return err
		}
	}
	if to == contract.StateReverted {
		if err := s.watchRelease(tx, rec); err != nil {
			return err
		}
	}
	data, _ := json.Marshal(contract.ActionEventData{ActionID: rec.ActionID, From: from, To: to, Owner: rec.Owner, Reason: truncate(reason, 256)})
	_, err := tx.AppendEvent(contract.Event{Type: contract.EventActionTransitioned, Target: rec.Target, Subject: contract.Subject{Kind: "action", ID: rec.ActionID}, Data: data})
	return err
}

func jsonUnmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// bumpSet increments a target's policy set revision and snapshots it.
func (s *Service) bumpSet(tx *store.Tx, target string, ch changed) (uint64, error) {
	var st setState
	if _, err := tx.Get(bucketSets, target, &st); err != nil {
		return 0, err
	}
	st.Revision++
	st.UpdatedAt = s.now()
	if err := tx.Put(bucketSets, target, st); err != nil {
		return 0, err
	}
	snap := setSnapshot{Revision: st.Revision, At: st.UpdatedAt, Policies: []snapshotPolicy{}}
	var active []*actionRecord
	err := s.forActive(tx, target, func(rec *actionRecord) error {
		if rec.PolicyID != "" {
			snap.Policies = append(snap.Policies, snapshotPolicy{PolicyID: rec.PolicyID, Revision: rec.PolicyRevision, ActionID: rec.ActionID})
			active = append(active, rec)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if snap.Effect, err = effectivePolicy(tx, target, active); err != nil {
		return 0, err
	}
	if err := tx.Put(bucketSetHistory, fmt.Sprintf("%s\x00%016x", target, st.Revision), snap); err != nil {
		return 0, err
	}
	// Every control that moved to revoking since the last revision is
	// absent from this one for the first time.
	var unstamped []*actionRecord
	if err := tx.ForEach(bucketRemovals, target+"\x00", "", func(k string, _ []byte) error {
		rec, err := getAction(tx, k[len(target)+1:])
		if err == nil && rec != nil && rec.RemovalSet == 0 {
			unstamped = append(unstamped, rec)
		}
		return err
	}); err != nil {
		return 0, err
	}
	for _, rec := range unstamped {
		rec.RemovalSet = st.Revision
		if err := putAction(tx, rec); err != nil {
			return 0, err
		}
	}
	data, _ := json.Marshal(map[string]any{"set_revision": st.Revision, "active_policies": len(snap.Policies)})
	if _, err := tx.AppendEvent(contract.Event{Type: contract.EventPolicySetChanged, Target: target, Subject: contract.Subject{Kind: "policy_set", ID: target, Revision: int(st.Revision)}, Data: data}); err != nil {
		return 0, err
	}
	ch[target] = true
	return st.Revision, nil
}

func (s *Service) forActive(tx *store.Tx, target string, fn func(*actionRecord) error) error {
	return tx.ForEach(bucketActive, target+"\x00", "", func(k string, _ []byte) error {
		rec, err := getAction(tx, k[len(target)+1:])
		if err != nil || rec == nil {
			return err
		}
		return fn(rec)
	})
}

func flagsFor(tx *store.Tx, target string) (targetFlags, error) {
	var f targetFlags
	_, err := tx.Get(bucketFlags, target, &f)
	return f, err
}

// requestDigest is the idempotency digest of an action request: a keyed
// digest, so the catalog never holds an unkeyed hash of predicate literals
// that a low-entropy guess could confirm.
func requestDigest(st *store.Store, r *contract.ActionRequest) string {
	data, _ := json.Marshal(r)
	return st.MAC([]byte("action-request"), data)
}

// Preview computes and stores an impact preview. It has no traffic effect.
func (s *Service) Preview(p contract.Principal, req contract.PreviewRequest) (contract.ImpactPreview, error) {
	var out contract.ImpactPreview
	err := s.store.Update(func(tx *store.Tx) error {
		now := s.now()
		scope, err := auth.LoadScope(tx, p, now)
		if err != nil {
			return err
		}
		if _, err := scope.RequireCapability(req.Target, contract.CapActionPreview); err != nil {
			if _, err2 := scope.RequireCapability(req.Target, capabilityFor(req.Type)); err2 != nil {
				return err
			}
		}
		// Previewing a source or body clause needs the same clause
		// capability as acting with it: a preview reports match counts.
		pred := req.Deny
		if req.Exemption != nil {
			pred = &req.Exemption.Predicate
		}
		if pred != nil {
			if apiErr := clausesImplemented(pred); apiErr != nil {
				return apiErr
			}
		}
		if pred != nil && pred.Source != nil {
			if _, err := scope.RequireCapability(req.Target, contract.CapSourcePredicate); err != nil {
				return err
			}
		}
		if pred != nil && pred.Body != nil {
			g, err := scope.RequireCapability(req.Target, contract.CapBodyPredicate)
			if err != nil {
				return err
			}
			if apiErr := bodyBound(g, pred); apiErr != nil {
				return apiErr
			}
			if err := s.bodyPreviewRate(tx, req.Target, now); err != nil {
				return err
			}
		}
		cfg, err := targets.Get(tx, req.Target)
		if err != nil {
			return err
		}
		in, _, err := s.compileProposal(tx, cfg, req.Type, req.Deny, req.Exemption)
		if err != nil {
			return err
		}
		out, err = computeImpact(tx, cfg, in, now)
		if err != nil {
			return err
		}
		if out.Budget, err = s.targetBudget(tx, cfg, ""); err != nil {
			return err
		}
		out.PreviewID = contract.NewID("ip")
		return tx.Put(bucketPreviews, out.PreviewID, storedPreview{ImpactPreview: out, Principal: p.PrincipalID})
	})
	return out, err
}

// bodyPreviewRate limits body-clause previews per target and hour, across
// all clients (body_inspection.max_body_previews_per_hour; 0 allows none).
// A preview reports how many recorded bodies a literal or pattern matches,
// so unbounded previews would be a guessing oracle for body contents.
func (s *Service) bodyPreviewRate(tx *store.Tx, target string, now time.Time) error {
	cfg, err := targets.Get(tx, target)
	if err != nil {
		return err
	}
	insp := cfg.Inspection()
	if insp == nil {
		return nil // compilation refuses the clause for this target
	}
	limit, n := insp.MaxBodyPreviewsPerHour, 0
	tx.ForEach(bucketBodyPreview, target+"\x00", target+"\x00"+store.TimeKey(now.Add(-time.Hour)), func(string, []byte) error {
		n++
		return nil
	})
	if n >= limit {
		return contract.Errorf(contract.ErrRateExceeded, "target allows %d body-clause previews per hour across all clients", limit)
	}
	return tx.PutRaw(bucketBodyPreview, target+"\x00"+store.TimeKey(now)+"\x00"+newSalt(), []byte{1})
}

// clauseCapabilities checks the capabilities source and body clauses need
// beyond the action type's own.
func clauseCapabilities(g contract.Grant, p *contract.RequestPredicate) *contract.APIError {
	if p == nil {
		return nil
	}
	if apiErr := clausesImplemented(p); apiErr != nil {
		return apiErr
	}
	if p.Source != nil && !g.Has(contract.CapSourcePredicate) {
		return contract.Errorf(contract.ErrCapabilityNotGranted, "a source clause requires %s", contract.CapSourcePredicate)
	}
	if p.Body != nil && !g.Has(contract.CapBodyPredicate) {
		return contract.Errorf(contract.ErrCapabilityNotGranted, "a body clause requires %s", contract.CapBodyPredicate)
	}
	return bodyBound(g, p)
}

// bodyBound checks a body clause's inspection bound against the grant.
func bodyBound(g contract.Grant, p *contract.RequestPredicate) *contract.APIError {
	if p.Body != nil && p.Body.MaxInspectBytes > g.Constraints.MaxBodyInspectBytes {
		return contract.Errorf(contract.ErrGrantScope, "max_inspect_bytes %d exceeds the grant's max_body_inspect_bytes %d", p.Body.MaxInspectBytes, g.Constraints.MaxBodyInspectBytes)
	}
	return nil
}

// clausesImplemented refuses clauses this build cannot execute, before any
// grant check, so the caller learns the platform cannot do it at all.
func clausesImplemented(p *contract.RequestPredicate) *contract.APIError {
	var apiErr *contract.APIError
	if p.Source != nil {
		if err := contract.RequireCapability("actions.source_predicate"); err != nil {
			errors.As(err, &apiErr)
			return apiErr
		}
	}
	if p.Body != nil {
		if err := contract.RequireCapability("actions.body_content_patch"); err != nil {
			errors.As(err, &apiErr)
			return apiErr
		}
	}
	return nil
}

func capabilityFor(actionType string) string {
	if actionType == contract.ActionPolicyExemption {
		return contract.CapPolicyExemption
	}
	return contract.CapRequestDeny
}

// compileProposal compiles a deny or exemption. For exemptions it also
// returns the deny action being carved from.
func (s *Service) compileProposal(tx *store.Tx, cfg contract.TargetConfig, actionType string, deny *contract.RequestPredicate, ex *contract.ExemptionSpec) (impactInput, *actionRecord, error) {
	in := impactInput{actionType: actionType, digest: PredicateDigest(tx.Store(), actionType, cfg.Target, deny, ex)}
	var err error
	switch actionType {
	case contract.ActionRequestDeny:
		in.match, err = Compile(tx, cfg, deny, "deny")
		return in, nil, err
	case contract.ActionPolicyExemption:
		target, err := getAction(tx, ex.DenyActionID)
		if err != nil {
			return in, nil, err
		}
		if target == nil || target.Target != cfg.Target {
			return in, nil, contract.Errorf(contract.ErrNotFound, "deny action not found on this target")
		}
		if target.Type != contract.ActionRequestDeny || !contract.IsActiveState(target.State) {
			return in, nil, contract.Errorf(contract.ErrActionState, "exemptions apply only to an active deny action")
		}
		pol, err := currentPolicy(tx, target.PolicyID)
		if err != nil {
			return in, nil, err
		}
		in.exempts = &pol.Match
		in.match, err = Compile(tx, cfg, &ex.Predicate, "exemption")
		return in, target, err
	}
	return in, nil, contract.Errorf(contract.ErrSchemaViolation, "unknown action type")
}

func currentPolicy(tx *store.Tx, policyID string) (contract.GatewayPolicy, error) {
	var head policyHead
	if found, err := tx.Get(bucketPolicies, policyID, &head); err != nil || !found {
		if err == nil {
			err = fmt.Errorf("policy %s missing", policyID)
		}
		return contract.GatewayPolicy{}, err
	}
	pol, _, err := policyRevision(tx, policyID, head.Revision)
	return pol, err
}

// policyRevision opens a stored policy revision. Compiled predicates can
// carry evidence-derived values (the path behind an opaque handle, salted
// digests of literals), so revisions are stored sealed.
func policyRevision(tx *store.Tx, policyID string, revision int) (contract.GatewayPolicy, bool, error) {
	var pol contract.GatewayPolicy
	raw := tx.GetRaw(bucketPolicyRevs, fmt.Sprintf("%s\x00%08d", policyID, revision))
	if raw == nil {
		return pol, false, nil
	}
	data, err := tx.OpenValue(policyContext(policyID, revision), raw, maxSealedRecord)
	if err != nil {
		return pol, false, fmt.Errorf("policy %s revision %d failed authentication: %w", policyID, revision, err)
	}
	return pol, true, json.Unmarshal(data, &pol)
}

// SavePolicyRevision stores a compiled policy revision sealed and bound to
// its policy ID and revision.
func SavePolicyRevision(tx *store.Tx, pol contract.GatewayPolicy) error {
	data, err := json.Marshal(pol)
	if err != nil {
		return err
	}
	sealed, err := tx.SealValue(policyContext(pol.PolicyID, pol.Revision), data)
	if err != nil {
		return err
	}
	return tx.PutRaw(bucketPolicyRevs, fmt.Sprintf("%s\x00%08d", pol.PolicyID, pol.Revision), sealed)
}

// Denied is returned with a denial; the denied attempt is persisted and its
// action ID is attached to the error details.
type Denied struct{ *contract.APIError }

// Create authorizes and records an action request. Every check runs inside
// one catalog transaction, so concurrent requests serialize against shared
// budgets. A denial is persisted as a denied action (and audited) before the
// error is returned.
//
// An idempotency key names one attempt, authorized or denied, and binds to
// its request digest. Replaying the same request returns the same action,
// or the same persisted denial with the same action_id; reusing the key for
// a different request is idempotency_conflict. A new attempt (including a
// retry after a transient denial such as a rate or concurrency limit) needs
// a new key.
func (s *Service) Create(p contract.Principal, req contract.ActionRequest) (contract.Action, error) {
	var out contract.Action
	var denial *contract.APIError
	ch := changed{}
	err := s.store.Update(func(tx *store.Tx) error {
		// Results and wakeups from an aborted attempt are not its outcome.
		out = contract.Action{}
		denial = nil
		ch = changed{}
		now := s.now()
		digest := requestDigest(s.store, &req)
		idemKey := p.PrincipalID + "\x00" + req.IdempotencyKey
		var prior idemEntry
		if found, err := tx.Get(bucketIdem, idemKey, &prior); err != nil {
			return err
		} else if found {
			if prior.Digest != digest {
				return contract.Errorf(contract.ErrIdempotencyConflict, "idempotency key was used with a different action request").WithDetail("action_id", prior.ActionID)
			}
			rec, err := getAction(tx, prior.ActionID)
			if err != nil {
				return err
			}
			if rec == nil {
				return fmt.Errorf("idempotency entry names missing action %s", prior.ActionID)
			}
			out = rec.Action
			// A key names one attempt, and its outcome is final: replaying a
			// denied attempt returns the same persisted denial.
			if rec.State == contract.StateDenied && rec.Denial != nil {
				denial = contract.Errorf(rec.Denial.Code, "%s", rec.Denial.Message).WithDetail("action_id", rec.ActionID)
			}
			return nil
		}
		reqCopy := req
		extFindings, _ := req.Citations.ResolvedExternalFindings()
		extIDs := contract.ExternalFindingIDsOf(extFindings)
		if len(extIDs) == 0 && len(req.ExternalFindingIDs) > 0 {
			extIDs = append([]string(nil), req.ExternalFindingIDs...)
		}
		primaryFinding := req.ExternalFindingID
		if primaryFinding == "" && len(extIDs) > 0 {
			primaryFinding = extIDs[0]
		}
		rec := &actionRecord{Action: contract.Action{
			Format: contract.FormatAction, ActionID: contract.NewID("ac"), Type: req.Type, Target: req.Target, Mode: req.Mode,
			Owner: p.PrincipalID, Origin: "agent_request", Request: &reqCopy, RequestDigest: digest, GrantID: req.GrantID, GrantRevision: req.GrantRevision,
			ExternalFindingID: primaryFinding, ExternalFindingIDs: extIDs, ExternalFindings: extFindings, LoopRunID: req.LoopRunID,
			CreatedAt: now, ClaimNotice: contract.ActionClaimNotice,
		}}
		if err := s.transition(tx, rec, contract.StateRequested, p.PrincipalID, "received"); err != nil {
			return err
		}
		apiErr := s.authorize(tx, p, rec, now, ch)
		if apiErr != nil {
			rec.Denial = &contract.Denial{Code: apiErr.Code, Message: apiErr.Message}
			if err := s.transition(tx, rec, contract.StateDenied, "platform", string(apiErr.Code)); err != nil {
				return err
			}
			if err := tx.PutRaw(bucketByTarget, rec.Target+"\x00"+rec.ActionID, nil); err != nil {
				return err
			}
			if err := tx.Put(bucketIdem, idemKey, idemEntry{ActionID: rec.ActionID, Digest: digest}); err != nil {
				return err
			}
			if err := tx.Audit(contract.AuditEntry{Principal: p.PrincipalID, Operation: "action.create", Target: req.Target, Subject: rec.ActionID, Outcome: "denied", Code: string(apiErr.Code)}); err != nil {
				return err
			}
			denial = apiErr.WithDetail("action_id", rec.ActionID)
			out = rec.Action
			return nil
		}
		if err := tx.PutRaw(bucketByTarget, rec.Target+"\x00"+rec.ActionID, nil); err != nil {
			return err
		}
		if err := tx.Put(bucketIdem, idemKey, idemEntry{ActionID: rec.ActionID, Digest: digest}); err != nil {
			return err
		}
		if err := tx.PutRaw(bucketRate, rec.Target+"\x00"+store.TimeKey(now)+"\x00"+rec.ActionID, []byte(p.PrincipalID+"\x00"+rec.GrantID)); err != nil {
			return err
		}
		out = rec.Action
		return tx.Audit(contract.AuditEntry{Principal: p.PrincipalID, Operation: "action.create", Target: req.Target, Subject: rec.ActionID, Outcome: "allowed"})
	})
	if err != nil {
		return contract.Action{}, err
	}
	s.notify(ch)
	if denial != nil {
		return out, denial
	}
	return out, nil
}

// authorize runs every check and, on success, compiles and installs the
// policy in the desired set. It returns a denial or nil.
func (s *Service) authorize(tx *store.Tx, p contract.Principal, rec *actionRecord, now time.Time, ch changed) *contract.APIError {
	req := rec.Request
	deny := func(err error) *contract.APIError {
		var apiErr *contract.APIError
		if errors.As(err, &apiErr) {
			return apiErr
		}
		s.log.Error("authorization error", "error_class", fmt.Sprintf("%T", err))
		return contract.Errorf(contract.ErrInternal, "authorization failed")
	}
	flags, err := flagsFor(tx, req.Target)
	if err != nil {
		return deny(err)
	}
	if flags.Suspended {
		return contract.Errorf(contract.ErrActionsSuspended, "new actions on this target are suspended by an operator")
	}
	grant, err := auth.ResolveGrant(tx, p, req.GrantID, req.GrantRevision, now)
	if err != nil {
		return deny(err)
	}
	if !grant.CoversTarget(req.Target) {
		return contract.Errorf(contract.ErrTargetOutOfScope, "grant does not cover this target")
	}
	if !grant.Has(capabilityFor(req.Type)) {
		return contract.Errorf(contract.ErrCapabilityNotGranted, "grant does not include %s", capabilityFor(req.Type))
	}
	if !grant.AllowsMode(req.Mode) {
		return contract.Errorf(contract.ErrModeNotGranted, "grant does not allow mode %s", req.Mode)
	}
	if req.DurationSeconds > grant.Constraints.MaxDurationSeconds {
		return contract.Errorf(contract.ErrDurationExceeded, "duration %ds exceeds the grant's %ds", req.DurationSeconds, grant.Constraints.MaxDurationSeconds)
	}
	pred := req.Predicate()
	if apiErr := clauseCapabilities(grant, pred); apiErr != nil {
		return apiErr
	}
	if pred.Conditions() > grant.Constraints.MaxPredicateConditions {
		return contract.Errorf(contract.ErrPolicyInvalid, "predicate has %d clauses; the grant allows %d", pred.Conditions(), grant.Constraints.MaxPredicateConditions)
	}
	cfg, err := targets.Get(tx, req.Target)
	if err != nil {
		return deny(err)
	}
	in, exempted, err := s.compileProposal(tx, cfg, req.Type, req.Deny, req.Exemption)
	if err != nil {
		return deny(err)
	}
	if apiErr := s.checkCitations(tx, grant, req, now); apiErr != nil {
		return apiErr
	}
	var stored storedPreview
	if found, err := tx.Get(bucketPreviews, req.PreviewID, &stored); err != nil {
		return deny(err)
	} else if !found || stored.Target != req.Target || stored.Type != req.Type || stored.PredicateDigest != in.digest {
		return contract.Errorf(contract.ErrPreviewInvalid, "preview_id does not match this target and predicate")
	} else if !now.Before(stored.ValidUntil) {
		return contract.Errorf(contract.ErrPreviewInvalid, "preview expired; request a new preview")
	}
	// Revalidate near execution: the platform recomputes impact rather than
	// trusting the earlier preview.
	impact, err := computeImpact(tx, cfg, in, now)
	if err != nil {
		return deny(err)
	}
	impact.PreviewID = req.PreviewID
	rec.Impact = &impact

	var renewed *actionRecord
	if req.Renews != "" {
		renewed, err = getAction(tx, req.Renews)
		if err != nil {
			return deny(err)
		}
		if renewed == nil || renewed.Target != req.Target || renewed.Type != req.Type {
			return contract.Errorf(contract.ErrNotFound, "renewed action not found on this target")
		}
		if !contract.IsActiveState(renewed.State) {
			return contract.Errorf(contract.ErrActionState, "only an active action can be renewed")
		}
		if renewed.Owner != p.PrincipalID && !hasReleaseOthers(tx, p, req.Target, now) {
			return contract.Errorf(contract.ErrOwnershipConflict, "renewing another owner's action requires action.release_others")
		}
	}
	if exempted != nil && exempted.Owner != p.PrincipalID && !hasReleaseOthers(tx, p, req.Target, now) {
		return contract.Errorf(contract.ErrOwnershipConflict, "an exemption to another owner's deny requires action.release_others")
	}

	if req.Type == contract.ActionRequestDeny && req.Mode == contract.ModeEnforce {
		if apiErr := impactBounds(grant, &impact); apiErr != nil {
			return apiErr
		}
	}

	// Budgets, computed over every owner's active actions on the target.
	exclude := ""
	if renewed != nil {
		exclude = renewed.ActionID
	}
	budget, err := s.targetBudget(tx, cfg, exclude)
	if err != nil {
		return deny(err)
	}
	impact.Budget = budget
	activeTarget, totalImpact := budget.ActiveControls, budget.ChargedImpactFraction
	activeGrant := 0
	err = s.forActive(tx, req.Target, func(a *actionRecord) error {
		if a.ActionID != exclude && a.Owner == p.PrincipalID && a.GrantID == grant.GrantID {
			activeGrant++
		}
		return nil
	})
	if err != nil {
		return deny(err)
	}
	if activeGrant >= grant.Constraints.MaxConcurrentActions {
		return contract.Errorf(contract.ErrConcurrencyExceeded, "grant allows %d concurrent actions", grant.Constraints.MaxConcurrentActions)
	}
	if activeTarget >= cfg.Limits.MaxActiveControls {
		return contract.Errorf(contract.ErrConcurrencyExceeded, "target allows %d active controls across all clients", cfg.Limits.MaxActiveControls)
	}
	charge, basis := 0.0, "not_charged"
	if req.Type == contract.ActionRequestDeny && req.Mode == contract.ModeEnforce {
		if impact.State == "sufficient" {
			charge, basis = impact.Baseline.MatchedFraction, "measured"
		} else {
			// Unknown impact is not zero impact. The grant allowed acting
			// without a sufficient baseline; the target must also waive its
			// impact budget for such controls, explicitly and boundedly.
			if budget.UnknownImpactControls >= cfg.Limits.MaxUnknownImpactControls {
				return contract.Errorf(contract.ErrImpactInsufficient, "impact is unknown (baseline %s); the target admits %d active controls with unknown impact and has %d", impact.State, cfg.Limits.MaxUnknownImpactControls, budget.UnknownImpactControls)
			}
			basis = "unknown_waived"
		}
		if totalImpact+charge > cfg.Limits.MaxTotalImpactFraction {
			return contract.Errorf(contract.ErrImpactExceeded, "combined impact of active controls would be %.3f; the target allows %.3f", totalImpact+charge, cfg.Limits.MaxTotalImpactFraction)
		}
	}
	grantRate, targetRate := 0, 0
	tx.ForEach(bucketRate, req.Target+"\x00", req.Target+"\x00"+store.TimeKey(now.Add(-time.Hour)), func(_ string, v []byte) error {
		targetRate++
		if string(v) == p.PrincipalID+"\x00"+grant.GrantID {
			grantRate++
		}
		return nil
	})
	if grantRate >= grant.Constraints.MaxActionsPerHour {
		return contract.Errorf(contract.ErrRateExceeded, "grant allows %d actions per hour", grant.Constraints.MaxActionsPerHour)
	}
	if targetRate >= cfg.Limits.MaxActionsPerHour {
		return contract.Errorf(contract.ErrRateExceeded, "target allows %d actions per hour across all clients", cfg.Limits.MaxActionsPerHour)
	}

	// Authorized: compile the policy revision and install it in the desired set.
	policyID := contract.NewID("po")
	revision := 1
	if renewed != nil {
		policyID = renewed.PolicyID
		revision = renewed.PolicyRevision + 1
	}
	kind := "deny"
	exempts := ""
	if req.Type == contract.ActionPolicyExemption {
		kind = "exemption"
		exempts = exempted.PolicyID
	}
	expires := now.Add(time.Duration(req.DurationSeconds) * time.Second)
	pol := contract.GatewayPolicy{
		Format: contract.FormatGatewayPolicy, PolicyID: policyID, Revision: revision, ActionID: rec.ActionID, Owner: p.PrincipalID,
		Target: req.Target, Kind: kind, ExemptsPolicy: exempts, Mode: req.Mode, Match: in.match, NotBefore: now, ExpiresAt: expires, DenyStatus: defaultDenyStatus,
	}
	if err := pol.Validate(); err != nil {
		return contract.Errorf(contract.ErrPolicyInvalid, "%s", err.Error())
	}
	if err := SavePolicyRevision(tx, pol); err != nil {
		return deny(err)
	}
	if err := tx.Put(bucketPolicies, policyID, policyHead{PolicyID: policyID, Revision: revision, ActionID: rec.ActionID, Owner: p.PrincipalID, Target: req.Target}); err != nil {
		return deny(err)
	}
	rec.PolicyID, rec.PolicyRevision = policyID, revision
	rec.ExpiresAt = &expires
	rec.AuthorizedAt = &now
	rec.GrantID, rec.GrantRevision = grant.GrantID, grant.Revision
	rec.ImpactCharged, rec.ImpactBasis = charge, basis
	if req.Mode == contract.ModeSimulate {
		rec.Verification = &contract.Verification{Format: contract.FormatVerification, State: "not_applicable", Method: "simulate_no_traffic_effect", Probes: []contract.ProbeObservation{}, Note: "simulate mode records would_deny decisions and changes no traffic"}
	}
	if err := s.transition(tx, rec, contract.StateAuthorized, "platform", "standing grant "+grant.GrantID); err != nil {
		return deny(err)
	}
	if renewed != nil {
		renewed.SupersededBy = rec.ActionID
		if err := s.transition(tx, renewed, contract.StateSuperseded, p.PrincipalID, "renewed by "+rec.ActionID); err != nil {
			return deny(err)
		}
	}
	if _, err := s.bumpSet(tx, req.Target, ch); err != nil {
		return deny(err)
	}
	if err := s.scheduleCustodyDeadline(tx, req.Target, []*actionRecord{rec}, now); err != nil {
		return deny(err)
	}
	return nil
}

// impactBounds applies the target's protected scope and labeled samples and
// the grant's impact limits to an enforce-mode deny. Admission applies it to
// the computed impact; revalidation applies it again with the protected scope
// and labeled samples in force now.
func impactBounds(grant contract.Grant, impact *contract.ImpactPreview) *contract.APIError {
	if len(impact.Protected) > 0 {
		return contract.Errorf(contract.ErrProtectedTarget, "predicate targets protected %s %s", impact.Protected[0].Kind, impact.Protected[0].ID)
	}
	if impact.State != "sufficient" && grant.Constraints.OnInsufficientBaseline != "allow" {
		return contract.Errorf(contract.ErrImpactInsufficient, "impact baseline is %s and the grant requires a sufficient baseline", impact.State)
	}
	// A traffic fraction from an insufficient or stale baseline is not
	// meaningful; when the grant allows acting without one, the fraction
	// limit is not applied (protected targets and labeled samples still
	// are, and the decision records the baseline state).
	if impact.State == "sufficient" && impact.Baseline.MatchedFraction > grant.Constraints.MaxImpactFraction {
		return contract.Errorf(contract.ErrImpactExceeded, "predicate matches %.3f of recent traffic; the grant allows %.3f", impact.Baseline.MatchedFraction, grant.Constraints.MaxImpactFraction)
	}
	if len(impact.Labeled.BenignMatched) > grant.Constraints.MaxBenignLabelMatches {
		return contract.Errorf(contract.ErrImpactExceeded, "predicate matches %d labeled benign samples; the grant allows %d", len(impact.Labeled.BenignMatched), grant.Constraints.MaxBenignLabelMatches)
	}
	return nil
}

// targetBudget sums the target-wide budget over every owner's active
// controls, except exclude (a control being renewed).
func (s *Service) targetBudget(tx *store.Tx, cfg contract.TargetConfig, exclude string) (contract.TargetBudget, error) {
	b := contract.TargetBudget{MaxActiveControls: cfg.Limits.MaxActiveControls, MaxTotalImpactFraction: cfg.Limits.MaxTotalImpactFraction, MaxUnknownImpactControls: cfg.Limits.MaxUnknownImpactControls}
	err := s.forActive(tx, cfg.Target, func(a *actionRecord) error {
		if a.ActionID == exclude {
			return nil
		}
		b.ActiveControls++
		b.ChargedImpactFraction += a.ImpactCharged
		if a.ImpactBasis == "unknown_waived" {
			b.UnknownImpactControls++
		}
		return nil
	})
	return b, err
}

func hasReleaseOthers(tx *store.Tx, p contract.Principal, target string, now time.Time) bool {
	scope, err := auth.LoadScope(tx, p, now)
	if err != nil {
		return false
	}
	_, err = scope.RequireCapability(target, contract.CapReleaseOthers)
	return err == nil
}

// checkCitations validates cited evidence (checkEvidence) and, when an
// incident is cited, that its exact revision is current and contains a cited
// observation.
func (s *Service) checkCitations(tx *store.Tx, grant contract.Grant, req *contract.ActionRequest, now time.Time) *contract.APIError {
	if apiErr := checkEvidence(tx, grant, req, now, now); apiErr != nil {
		return apiErr
	}
	return checkIncident(tx, req)
}

// checkEvidence validates cited evidence against the grant: same target,
// the grant's durability and custody conditions as they hold now, and
// freshness at the decision instant at. Revalidation repeats it with the
// original decision instant, so a grant that now demands fresher or more
// durable evidence, or evidence whose custody weakened, constrains
// controls already authorized.
func checkEvidence(tx *store.Tx, grant contract.Grant, req *contract.ActionRequest, at, now time.Time) *contract.APIError {
	if len(req.Citations.EvidenceIDs) == 0 {
		extFindings, err := req.Citations.ResolvedExternalFindings()
		if err != nil {
			return contract.Errorf(contract.ErrCitationInvalid, "%s", err.Error())
		}
		if len(extFindings) > 0 {
			if !grant.Has(contract.CapExternalProofCitation) {
				return contract.Errorf(contract.ErrCapabilityNotGranted, "external proof citations require %s", contract.CapExternalProofCitation)
			}
			return nil
		}
		return contract.Errorf(contract.ErrCitationInvalid, "action requires cited evidence")
	}
	var newest time.Time
	for _, id := range req.Citations.EvidenceIDs {
		// HTTP or sensor (E05) evidence; a sensor record is final, and its
		// freshness is its source occurrence time (none for historic or
		// unknown-time evidence).
		ce, found, err := tx.CitedEvidence(id)
		if err != nil {
			return contract.Errorf(contract.ErrInternal, "citation lookup failed")
		}
		if !found || ce.Target != req.Target {
			return contract.Errorf(contract.ErrCitationInvalid, "citation is not evidence of this target").WithDetail("evidence_id", id)
		}
		obs := ce.Observation
		if ce.Sensor {
			obs = contract.Observation{EvidenceID: id, Target: ce.Target, Durability: ce.Durability, Completeness: ce.Completeness}
		} else if openEvidence(tx, obs) && grant.Constraints.Finality() != "open" {
			return contract.Errorf(contract.ErrEvidenceNotFinal, "cited evidence belongs to a transaction that is still open; the grant requires final evidence (min_evidence_finality: open allows it)").WithDetail("evidence_id", id)
		}
		if grant.Constraints.RequireCompleteCapture && ce.Completeness.Status != contract.CompletenessComplete {
			return contract.Errorf(contract.ErrEvidenceIncomplete, "the grant requires complete captures; this evidence is %s", ce.Completeness.Status).WithDetail("evidence_id", id)
		}
		if apiErr := checkCustody(tx, grant.Constraints, obs, now); apiErr != nil {
			return apiErr.WithDetail("evidence_id", id)
		}
		if ce.FreshAt.After(newest) {
			newest = ce.FreshAt
		}
	}
	if at.Sub(newest) > time.Duration(grant.Constraints.MaxEvidenceAgeSeconds)*time.Second {
		return contract.Errorf(contract.ErrEvidenceStale, "newest cited evidence is older than the grant's %ds", grant.Constraints.MaxEvidenceAgeSeconds)
	}
	return nil
}

// checkCustody applies the grant's durability and custody conditions to
// one cited record as it is now (docs/e03-custody-contract.md section 9).
// confirmed_lost evidence never qualifies.
func checkCustody(tx *store.Tx, c contract.GrantConstraints, obs contract.Observation, now time.Time) *contract.APIError {
	state := obs.Durability.Archive
	if state == contract.ArchiveLost {
		return contract.Errorf(contract.ErrEvidenceDurability, "cited evidence is confirmed_lost; it never satisfies a grant")
	}
	if c.MinEvidenceDurability == contract.ArchiveCommitted {
		switch state {
		case contract.ArchiveCommitted:
			return nil
		case contract.ArchiveLocalOnly, "":
			return contract.Errorf(contract.ErrEvidenceDurability, "the grant requires remotely archived evidence; this evidence is local_only (no archive exists in this profile)")
		}
		return contract.Errorf(contract.ErrEvidenceDurability, "the grant requires remotely archived evidence; this evidence is %s and waits for archive commitment", state)
	}
	if obs.Durability.State != contract.DurabilityLocalDurable {
		return contract.Errorf(contract.ErrEvidenceDurability, "cited evidence is not local_durable")
	}
	if state == contract.ArchiveOverdue && !c.OverdueAllowed() {
		return contract.Errorf(contract.ErrEvidenceDurability, "cited evidence is overdue for archive commitment; the grant does not accept overdue evidence")
	}
	if c.MaxArchivePendingSeconds > 0 && (state == contract.ArchivePending || state == contract.ArchiveOverdue) {
		since, err := pendingSince(tx, obs)
		if err != nil {
			return contract.Errorf(contract.ErrInternal, "custody lookup failed")
		}
		if waited := now.Sub(since); waited > time.Duration(c.MaxArchivePendingSeconds)*time.Second {
			return contract.Errorf(contract.ErrEvidenceDurability, "cited evidence has waited %s for archive commitment; the grant allows %ds", waited.Round(time.Second), c.MaxArchivePendingSeconds)
		}
	}
	return nil
}

// pendingSince is when a pending record was (last) queued for archival.
func pendingSince(tx *store.Tx, obs contract.Observation) (time.Time, error) {
	a, _, found, err := archive.CustodyView{}.Custody(tx, obs.EvidenceID)
	if err != nil {
		return time.Time{}, err
	}
	if found && a.QueuedAt != nil {
		return *a.QueuedAt, nil
	}
	if obs.Durability.LocalDurable != nil {
		return *obs.Durability.LocalDurable, nil
	}
	return obs.ObservedAt, nil
}

// openEvidence reports whether an observation is semantically partial: an
// open-stage record, or a segment of a transaction that has not ended.
func openEvidence(tx *store.Tx, obs contract.Observation) bool {
	switch {
	case obs.Stage == contract.StageOpen:
		return true
	case obs.Kind == contract.KindStreamSegment && obs.Segment != nil:
		e, err := tx.Transaction(obs.Target, obs.Segment.RequestID)
		return err != nil || e == nil || e.State == store.TxOpen
	}
	return false
}

// checkIncident is an admission-time check: a control authorized against the
// then-current incident revision stays valid as the incident evolves.
func checkIncident(tx *store.Tx, req *contract.ActionRequest) *contract.APIError {
	if req.Citations.IncidentID != "" {
		current, target, found, err := detect.CurrentRevision(tx, req.Citations.IncidentID)
		if err != nil {
			return contract.Errorf(contract.ErrInternal, "incident lookup failed")
		}
		if !found || target != req.Target {
			return contract.Errorf(contract.ErrCitationInvalid, "cited incident is not on this target")
		}
		if req.Citations.IncidentRevision != current {
			return contract.Errorf(contract.ErrStaleRevision, "incident revision %d is not current (current is %d)", req.Citations.IncidentRevision, current)
		}
		rev, _, err := detect.Revision(tx, req.Citations.IncidentID, current)
		if err != nil {
			return contract.Errorf(contract.ErrInternal, "incident lookup failed")
		}
		for _, id := range req.Citations.EvidenceIDs {
			if detect.EvidenceInIncident(rev, id) {
				return nil
			}
		}
		return contract.Errorf(contract.ErrCitationInvalid, "at least one citation must be evidence of the cited incident revision")
	}
	return nil
}

// View returns an action as seen by the caller. Literal predicate values are
// redacted for anyone but the owner and admins.
func View(rec contract.Action, viewer contract.Principal) contract.Action {
	if viewer.PrincipalID == rec.Owner || viewer.Role == contract.RoleAdmin || rec.Request == nil {
		return rec
	}
	redact := func(p *contract.RequestPredicate) *contract.RequestPredicate {
		if p == nil {
			return nil
		}
		cp := *p
		cp.Headers = append([]contract.FieldCondition(nil), p.Headers...)
		cp.Query = append([]contract.FieldCondition(nil), p.Query...)
		for i := range cp.Headers {
			if cp.Headers[i].Value != "" {
				cp.Headers[i].Value = "[redacted]"
			}
		}
		for i := range cp.Query {
			if cp.Query[i].Value != "" {
				cp.Query[i].Value = "[redacted]"
			}
		}
		return &cp
	}
	req := *rec.Request
	req.Deny = redact(req.Deny)
	if req.Exemption != nil {
		ex := *req.Exemption
		ex.Predicate = *redact(&ex.Predicate)
		req.Exemption = &ex
	}
	rec.Request = &req
	return rec
}

// Get returns an action if its target is in the caller's scope.
func (s *Service) Get(p contract.Principal, id string) (contract.Action, error) {
	var out contract.Action
	err := s.store.View(func(tx *store.Tx) error {
		rec, err := getAction(tx, id)
		if err != nil {
			return err
		}
		if rec == nil || !inScope(tx, p, rec.Target, s.now()) {
			return contract.Errorf(contract.ErrNotFound, "not found")
		}
		out = View(rec.Action, p)
		return nil
	})
	return out, err
}

func inScope(tx *store.Tx, p contract.Principal, target string, now time.Time) bool {
	if p.Role == contract.RoleAdmin {
		return true
	}
	scope, err := auth.LoadScope(tx, p, now)
	return err == nil && scope.CoversTarget(target)
}

// Events returns the append-only ledger of an action.
func (s *Service) Events(p contract.Principal, id string) ([]contract.ActionEvent, error) {
	out := []contract.ActionEvent{}
	err := s.store.View(func(tx *store.Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		out = out[:0]
		rec, err := getAction(tx, id)
		if err != nil {
			return err
		}
		if rec == nil || !inScope(tx, p, rec.Target, s.now()) {
			return contract.Errorf(contract.ErrNotFound, "not found")
		}
		return tx.ForEach(bucketEvents, id+"\x00", "", func(_ string, raw []byte) error {
			var ev contract.ActionEvent
			if err := json.Unmarshal(raw, &ev); err != nil {
				return err
			}
			out = append(out, ev)
			return nil
		})
	})
	return out, err
}

// List returns actions on a target (newest last), optionally by state.
func (s *Service) List(p contract.Principal, target, state string, limit int) ([]contract.Action, error) {
	out := []contract.Action{}
	err := s.store.View(func(tx *store.Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		out = out[:0]
		if !inScope(tx, p, target, s.now()) {
			return contract.Errorf(contract.ErrTargetOutOfScope, "target is outside the caller's grants")
		}
		return tx.ForEach(bucketByTarget, target+"\x00", "", func(k string, _ []byte) error {
			rec, err := getAction(tx, k[len(target)+1:])
			if err != nil || rec == nil {
				return err
			}
			if state == "" || rec.State == state {
				out = append(out, View(rec.Action, p))
			}
			if len(out) > limit {
				out = out[1:]
			}
			return nil
		})
	})
	return out, err
}

// Revoke releases a control. The owner may always release its own control;
// releasing another owner's requires action.release_others. Admin recovery
// uses RevokeControls instead.
func (s *Service) Revoke(p contract.Principal, id, reason string) (contract.Action, error) {
	var out contract.Action
	ch := changed{}
	err := s.store.Update(func(tx *store.Tx) error {
		now := s.now()
		rec, err := getAction(tx, id)
		if err != nil {
			return err
		}
		if rec == nil || !inScope(tx, p, rec.Target, now) {
			return contract.Errorf(contract.ErrNotFound, "not found")
		}
		if rec.Owner != p.PrincipalID && !hasReleaseOthers(tx, p, rec.Target, now) {
			tx.Audit(contract.AuditEntry{Principal: p.PrincipalID, Operation: "action.revoke", Target: rec.Target, Subject: id, Outcome: "denied", Code: string(contract.ErrOwnershipConflict)})
			return contract.Errorf(contract.ErrOwnershipConflict, "releasing another owner's control requires action.release_others")
		}
		if !contract.IsActiveState(rec.State) {
			return contract.Errorf(contract.ErrActionState, "action is %s", rec.State)
		}
		rec.RevokedBy = p.PrincipalID
		if err := s.transition(tx, rec, contract.StateRevoking, p.PrincipalID, "revoked: "+reason); err != nil {
			return err
		}
		if _, err := s.bumpSet(tx, rec.Target, ch); err != nil {
			return err
		}
		out = View(rec.Action, p)
		return tx.Audit(contract.AuditEntry{Principal: p.PrincipalID, Operation: "action.revoke", Target: rec.Target, Subject: id, Outcome: "allowed", Reason: reason})
	})
	if err == nil {
		s.notify(ch)
	}
	return out, err
}

// ReleaseForGrant runs inside grant revocation: every active control issued
// under the grant moves to revoking, and the grant's targets are reconciled,
// because the grant may also have supplied supplemental authority (such as
// action.release_others) to controls issued under another grant.
func (s *Service) ReleaseForGrant(tx *store.Tx, g contract.Grant) error {
	ch := changed{}
	for _, target := range g.Targets {
		var hit []*actionRecord
		if err := s.forActive(tx, target, func(rec *actionRecord) error {
			if rec.GrantID == g.GrantID {
				hit = append(hit, rec)
			}
			return nil
		}); err != nil {
			return err
		}
		for _, rec := range hit {
			if err := s.transition(tx, rec, contract.StateRevoking, "platform", "grant revoked"); err != nil {
				return err
			}
		}
		if len(hit) > 0 {
			if _, err := s.bumpSet(tx, target, ch); err != nil {
				return err
			}
		}
		if err := s.releaseDetectionRulesForGrant(tx, g, target, ch); err != nil {
			return err
		}
		if _, err := s.reconcile(tx, target, false, ch); err != nil {
			return err
		}
	}
	tx.OnCommit(func() { s.notify(ch) })
	return nil
}

// ExpireDue moves controls whose lease ended to expired. Gateways enforce
// expiry locally as well; this keeps the ledger and desired set truthful.
func (s *Service) ExpireDue() (int, error) {
	n := 0
	ch := changed{}
	err := s.store.Update(func(tx *store.Tx) error {
		n = 0 // a retried transaction starts over
		now := s.now()
		var due []*actionRecord
		owners := map[string]map[string]bool{} // owner -> targets with its active controls
		if err := tx.ForEach(bucketActive, "", "", func(k string, _ []byte) error {
			rec, err := getAction(tx, k[strings.IndexByte(k, 0)+1:])
			if err != nil || rec == nil {
				return err
			}
			if rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt) {
				due = append(due, rec)
			}
			if owners[rec.Owner] == nil {
				owners[rec.Owner] = map[string]bool{}
			}
			owners[rec.Owner][rec.Target] = true
			return nil
		}); err != nil {
			return err
		}
		// Revoking actions that pass their expiry also end as expired. They
		// are all in the removal index (backfilled once for state written
		// before the index existed), so the sweep never scans history.
		if err := s.backfillRemovals(tx); err != nil {
			return err
		}
		if err := tx.ForEach(bucketRemovals, "", "", func(k string, _ []byte) error {
			rec, err := getAction(tx, k[strings.IndexByte(k, 0)+1:])
			if err != nil || rec == nil {
				return err
			}
			if rec.State == contract.StateRevoking && rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt) {
				due = append(due, rec)
			}
			return nil
		}); err != nil {
			return err
		}
		touched := map[string]bool{}
		seen := map[string]bool{}
		for _, rec := range due {
			if seen[rec.ActionID] {
				continue
			}
			seen[rec.ActionID] = true
			if err := s.transition(tx, rec, contract.StateExpired, "platform", "lease expired"); err != nil {
				return err
			}
			touched[rec.Target] = true
			n++
		}
		for target := range touched {
			if _, err := s.bumpSet(tx, target, ch); err != nil {
				return err
			}
		}
		// A grant whose validity window ended since the last sweep may have
		// authorized active controls, directly or as supplemental authority;
		// their targets are reconciled now rather than at the next executor
		// poll. The first sweep after start covers every ended grant.
		since := time.Unix(0, s.grantSweep.Load())
		ended := map[string]bool{}
		for owner, onTargets := range owners {
			grants, err := auth.GrantsFor(tx, owner)
			if err != nil {
				return err
			}
			for _, g := range grants {
				if g.ValidUntil == nil || now.Before(*g.ValidUntil) || !g.ValidUntil.After(since) {
					continue
				}
				for target := range onTargets {
					if g.CoversTarget(target) {
						ended[target] = true
					}
				}
			}
		}
		for target := range ended {
			if _, err := s.reconcile(tx, target, false, ch); err != nil {
				return err
			}
		}
		tx.OnCommit(func() { s.grantSweep.Store(now.UnixNano()) })
		return nil
	})
	if err == nil {
		s.notify(ch)
	}
	return n, err
}

// backfillRemovals indexes revoking actions recorded before the removal
// index existed. They carry no removal revision, so no receipt can confirm
// their removal; they end at lease expiry. It also puts reverted controls
// whose lease has not ended, recorded before the release watch existed,
// under that watch (see retireStale). It runs once per process.
func (s *Service) backfillRemovals(tx *store.Tx) error {
	if s.backfilled.Load() {
		return nil
	}
	if tx.GetRaw(bucketMigrations, "removal-index") == nil {
		if err := tx.ForEach(bucketByTarget, "", "", func(k string, _ []byte) error {
			rec, err := getAction(tx, k[strings.IndexByte(k, 0)+1:])
			if err != nil || rec == nil || rec.State != contract.StateRevoking {
				return err
			}
			return tx.PutRaw(bucketRemovals, k, nil)
		}); err != nil {
			return err
		}
		if err := tx.PutRaw(bucketMigrations, "removal-index", []byte("1")); err != nil {
			return err
		}
	}
	if tx.GetRaw(bucketMigrations, "release-watch") == nil {
		var reverted []*actionRecord
		if err := tx.ForEach(bucketByTarget, "", "", func(k string, _ []byte) error {
			rec, err := getAction(tx, k[strings.IndexByte(k, 0)+1:])
			if err == nil && rec != nil && rec.State == contract.StateReverted {
				reverted = append(reverted, rec)
			}
			return err
		}); err != nil {
			return err
		}
		for _, rec := range reverted {
			if err := s.watchRelease(tx, rec); err != nil {
				return err
			}
		}
		if err := tx.PutRaw(bucketMigrations, "release-watch", []byte("1")); err != nil {
			return err
		}
	}
	tx.OnCommit(func() { s.backfilled.Store(true) })
	return nil
}

// RunExpiry runs ExpireDue periodically until ctx ends.
func (s *Service) RunExpiry(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.ExpireDue(); err != nil {
				s.log.Error("expiry sweep failed", "error_class", fmt.Sprintf("%T", err))
			}
		}
	}
}

// IndexMetadataReferences builds protection for pre-schema5 action records.
// The caller bounds its scan and commits its cursor with these references.
func IndexMetadataReferences(tx *store.Tx, id string) error {
	rec, err := getAction(tx, id)
	if err != nil {
		return err
	}
	if rec == nil || rec.ActionID != id {
		return fmt.Errorf("invalid action metadata reference %s", id)
	}
	if rec.Request == nil {
		return nil
	}
	return tx.ProtectEvidence("action", id, rec.Target, rec.Request.Citations.EvidenceIDs)
}

func (s *Service) IndexActiveHandleOwners(tx *store.Tx) error {
	return tx.ForEach(bucketActive, "", "", func(key string, _ []byte) error {
		i := strings.LastIndexByte(key, 0)
		if i < 0 {
			return store.ErrIntegrity
		}
		rec, err := getAction(tx, key[i+1:])
		if err != nil {
			return err
		}
		if rec == nil || !contract.IsActiveState(rec.State) || rec.ActionID != key[i+1:] || rec.Target != key[:i] {
			return store.ErrIntegrity
		}
		if rec.Request == nil {
			// Operator restoration uses a sealed, self-contained compiled policy,
			// rather than handles in an agent request. It is a valid legacy owner
			// migration input and has no matching-literal references to retain.
			if rec.Origin != "operator_restore" || rec.RestoredFrom == "" || rec.PolicyID == "" || rec.PolicyRevision < 1 {
				return store.ErrIntegrity
			}
			p, found, err := policyRevision(tx, rec.PolicyID, rec.PolicyRevision)
			if err != nil {
				return err
			}
			if !found || p.ActionID != rec.ActionID || p.Target != rec.Target {
				return store.ErrIntegrity
			}
			return nil
		}
		return features.SetHandleOwner(tx, "action/"+rec.ActionID, rec.Target, features.PredicateHandles(rec.Request.Predicate()))
	})
}
