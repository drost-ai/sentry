package action

import (
	"fmt"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/targets"
)

// Verification freshness (EC-14 EL-03, EL2-01). A verification describes
// what the gateways enforced when its probes ran: its scope names each
// eligible executor's instance and the effective policy of the set revision
// it last acknowledged (see contract.VerificationScope). The scope is
// recomputed whenever an acknowledgment or a membership change commits; a
// stored verification whose scope is no longer current is retired to
// superseded_verification (kept as history), the control returns to applied,
// and verification of the current scope is queued. Release verification is
// retired the same way while the released policy's lease lasts: after it,
// every executor drops the policy on its own clock, so no replacement can
// reinstate it.

// bucketReleaseWatch indexes reverted controls whose lease has not ended,
// per target, so their release verification can be retired when its scope
// changes.
const bucketReleaseWatch = "release_watch"

// Reverify lists controls whose stored verification was retired and must
// be verified again: Verify (applied controls) and Release (released ones).
type Reverify struct {
	Verify, Release []string
}

// effectivePolicy is the effective policy of target's active controls now:
// its protected scope and every enforce-mode policy revision.
func effectivePolicy(tx *store.Tx, target string, active []*actionRecord) (string, error) {
	cfg, err := targets.Get(tx, target)
	if err != nil {
		return "", err
	}
	p := contract.EffectivePolicy{Protected: ProtectedScope(cfg), Policies: []contract.PolicyRevision{}}
	for _, rec := range active {
		if rec.PolicyID != "" && rec.Mode == contract.ModeEnforce {
			p.Policies = append(p.Policies, contract.PolicyRevision{PolicyID: rec.PolicyID, Revision: rec.PolicyRevision})
		}
	}
	return contract.EffectDigest(p), nil
}

// snapshotEffect is the effective-policy digest of target's set revision
// ("" for revision 0 or a revision recorded before digests existed).
func snapshotEffect(tx *store.Tx, target string, revision uint64) (string, error) {
	if revision == 0 {
		return "", nil
	}
	var snap setSnapshot
	_, err := tx.Get(bucketSetHistory, fmt.Sprintf("%s\x00%016x", target, revision), &snap)
	return snap.Effect, err
}

// noteAcknowledged records the newest set revision any executor of target
// acknowledged (the legacy rollout's scope).
func noteAcknowledged(tx *store.Tx, target string, revision uint64) error {
	var st setState
	if _, err := tx.Get(bucketSets, target, &st); err != nil {
		return err
	}
	if revision <= st.Acked {
		return nil
	}
	st.Acked = revision
	return tx.Put(bucketSets, target, st)
}

// VerificationScope returns the scope a verification of a must cover now.
func VerificationScope(tx *store.Tx, a contract.Action) (contract.VerificationScope, error) {
	sc, err := targetScope(tx, a.Target)
	sc.PolicyRevision = a.PolicyRevision
	return sc, err
}

// targetScope is the current verification scope of target without a policy
// revision: the desired set revision and, under membership, the generation
// and every eligible executor with the instance and set revision it last
// acknowledged and that revision's effective policy; without membership,
// the effective policy last acknowledged on the target.
func targetScope(tx *store.Tx, target string) (contract.VerificationScope, error) {
	var set setState
	if _, err := tx.Get(bucketSets, target, &set); err != nil {
		return contract.VerificationScope{}, err
	}
	sc := contract.VerificationScope{SetRevision: set.Revision, Executors: []contract.VerifiedExecutor{}}
	m, err := Membership(tx, target)
	if err != nil {
		return sc, err
	}
	if m.Generation == 0 || len(m.Gateways) == 0 {
		sc.Effect, err = snapshotEffect(tx, target, set.Acked)
		return sc, err
	}
	sc.MembershipGeneration = m.Generation
	for _, g := range m.Gateways {
		e := contract.VerifiedExecutor{Executor: g.Executor, Gateway: g.Name}
		var inst executorInstance
		found, err := tx.Get(bucketInstances, g.Executor, &inst)
		if err != nil {
			return sc, err
		}
		if found {
			e.Instance = contract.ExecutorInstance{Lineage: inst.Lineage, Counter: inst.Counter}.String()
		}
		var st ExecutorStatus
		if found, err = tx.Get(bucketExecutors, g.Executor, &st); err != nil {
			return sc, err
		}
		if found && !st.LastAck.IsZero() && st.Target == target {
			e.SetRevision = st.AckedSet
			if e.Effect, err = snapshotEffect(tx, target, st.AckedSet); err != nil {
				return sc, err
			}
		}
		sc.Executors = append(sc.Executors, e)
	}
	return sc, nil
}

// retireStale retires every stored verification on target whose scope is
// no longer current: an applied, verified or verification-failed control's
// verification and a watched released control's release verification. Each
// is kept as superseded_verification with what changed; a control that was
// verified or verification_failed returns to applied. The result lists what
// to verify again.
func (s *Service) retireStale(tx *store.Tx, target string) (Reverify, error) {
	var out Reverify
	base, err := targetScope(tx, target)
	if err != nil {
		return out, err
	}
	changeOf := func(rec *actionRecord, v *contract.Verification) string {
		if v == nil || rec.Mode == contract.ModeSimulate || v.State == "not_applicable" {
			return ""
		}
		cur := base
		cur.PolicyRevision = rec.PolicyRevision
		return v.Scope.ScopeChange(cur)
	}
	retire := func(v contract.Verification, change string) *contract.Verification {
		v.Note = prefixNote("retired after it was recorded: "+change, v.Note)
		return &v
	}
	var applied []*actionRecord
	if err := s.forActive(tx, target, func(rec *actionRecord) error {
		if isApplied(rec.State) && changeOf(rec, rec.Verification) != "" {
			applied = append(applied, rec)
		}
		return nil
	}); err != nil {
		return out, err
	}
	for _, rec := range applied {
		change := changeOf(rec, rec.Verification)
		rec.SupersededVerification, rec.Verification = retire(*rec.Verification, change), nil
		if rec.State == contract.StateApplied {
			if err := putAction(tx, rec); err != nil {
				return out, err
			}
		} else if err := s.transition(tx, rec, contract.StateApplied, "platform", "the verified scope is no longer current: "+change+"; verifying the current scope"); err != nil {
			return out, err
		}
		out.Verify = append(out.Verify, rec.ActionID)
	}
	var watched []string
	if err := tx.ForEach(bucketReleaseWatch, target+"\x00", "", func(k string, _ []byte) error {
		watched = append(watched, k)
		return nil
	}); err != nil {
		return out, err
	}
	now := s.now()
	for _, k := range watched {
		rec, err := getAction(tx, k[strings.IndexByte(k, 0)+1:])
		if err != nil {
			return out, err
		}
		if rec == nil || rec.State != contract.StateReverted || rec.ExpiresAt == nil || !now.Before(*rec.ExpiresAt) {
			if err := tx.Delete(bucketReleaseWatch, k); err != nil {
				return out, err
			}
			continue
		}
		if change := changeOf(rec, rec.ReleaseVerification); change != "" {
			rec.SupersededVerification, rec.ReleaseVerification = retire(*rec.ReleaseVerification, change), nil
			if err := putAction(tx, rec); err != nil {
				return out, err
			}
			out.Release = append(out.Release, rec.ActionID)
		}
	}
	return out, nil
}

// watchRelease indexes a control that was just reverted while its lease
// lasts.
func (s *Service) watchRelease(tx *store.Tx, rec *actionRecord) error {
	if rec.ExpiresAt == nil || !s.now().Before(*rec.ExpiresAt) {
		return nil
	}
	return tx.PutRaw(bucketReleaseWatch, rec.Target+"\x00"+rec.ActionID, nil)
}

// Due lists controls whose verification is due: applied without a current
// verification, and reverted within their lease without a current release
// verification. The catalog, not the verifier's in-memory queue, is the
// durable record of this, so a verifier (re)started at any time finds
// verification work whose queue entry was lost.
func (s *Service) Due() (verify, release []string, err error) {
	err = s.store.View(func(tx *store.Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		verify, release = verify[:0], release[:0]
		now := s.now()
		if err := tx.ForEach(bucketActive, "", "", func(k string, _ []byte) error {
			rec, err := getAction(tx, k[strings.IndexByte(k, 0)+1:])
			if err == nil && rec != nil && isApplied(rec.State) && rec.Verification == nil {
				verify = append(verify, rec.ActionID)
			}
			return err
		}); err != nil {
			return err
		}
		return tx.ForEach(bucketReleaseWatch, "", "", func(k string, _ []byte) error {
			rec, err := getAction(tx, k[strings.IndexByte(k, 0)+1:])
			if err == nil && rec != nil && rec.State == contract.StateReverted && rec.ReleaseVerification == nil && rec.ExpiresAt != nil && now.Before(*rec.ExpiresAt) {
				release = append(release, rec.ActionID)
			}
			return err
		})
	})
	return verify, release, err
}
