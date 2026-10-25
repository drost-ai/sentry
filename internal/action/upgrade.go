package action

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/drost-ai/sentry/internal/assessments"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/targets"
)

// Catalog upgrade (PF-12 R2-02, R3-01, R3-02).
//
// Earlier builds stored action requests, compiled policy revisions, labeled
// target samples and assessment summaries in plaintext, used unkeyed SHA-256
// request digests and recorded no impact basis. Readers now accept only the
// sealed, keyed forms. UpgradeCatalog converts an older catalog in one
// transaction before the platform serves. Each step is versioned by its own
// marker and runs once:
//
//   - sealed-records: target configurations, policy revisions, actions and
//     their idempotency entries; previews are dropped and active controls
//     revalidated;
//   - sealed-assessments: assessments and their idempotency entries.
//
// Every record a step reads is validated before anything is converted: its
// structure (strict decoding, the contract schema the API serves it under),
// its identity against its storage key, and its references (an idempotency
// entry names an action of its principal with that key; an authorized action
// names an existing policy revision, which names it back). A record is
// classified by its structure (a sealed value starts with the seal header
// and must authenticate; a legacy one is JSON of the expected shape), never
// by falling back to plaintext after an authentication failure. Any record
// that fails stops the upgrade: the transaction is discarded, no marker is
// written, nothing changes and the platform does not start.
const (
	upgradeMarker     = "sealed-records"
	assessmentsMarker = "sealed-assessments"
)

// UpgradeReport counts what the upgrade converted.
type UpgradeReport struct {
	Ran             bool `json:"ran"`
	TargetConfigs   int  `json:"target_configs_sealed"`
	PolicyRevisions int  `json:"policy_revisions_sealed"`
	ActionRequests  int  `json:"action_requests_sealed"`
	RequestDigests  int  `json:"request_digests_rekeyed"`
	IdempotencyKeys int  `json:"idempotency_keys_rekeyed"`
	ImpactBases     int  `json:"impact_bases_classified"`
	ProbeErrors     int  `json:"probe_errors_redacted"`
	Previews        int  `json:"previews_dropped"`
	Revoked         int  `json:"controls_revoked"`
	Assessments     int  `json:"assessments_sealed"`
}

// UpgradeCatalog runs every upgrade step the catalog has not had, in one
// transaction. After the record step, every active control is revalidated
// under the current contract, so an upgraded control is not grandfathered
// (for example, one admitted with unknown impact before the target waiver
// existed).
func (s *Service) UpgradeCatalog() (UpgradeReport, error) {
	var rep UpgradeReport
	ch := changed{}
	err := s.store.Update(func(tx *store.Tx) error {
		rep = UpgradeReport{}
		if tx.GetRaw(bucketMigrations, upgradeMarker) == nil {
			rep.Ran = true
			if err := s.upgradeRecords(tx, &rep, ch); err != nil {
				return err
			}
			if err := tx.PutRaw(bucketMigrations, upgradeMarker, []byte("1")); err != nil {
				return err
			}
		}
		if tx.GetRaw(bucketMigrations, assessmentsMarker) == nil {
			rep.Ran = true
			var err error
			if rep.Assessments, err = assessments.SealLegacy(tx); err != nil {
				return err
			}
			if err := tx.PutRaw(bucketMigrations, assessmentsMarker, []byte("1")); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return UpgradeReport{}, fmt.Errorf("catalog upgrade: %w; nothing was changed", err)
	}
	s.notify(ch)
	return rep, nil
}

func (s *Service) upgradeRecords(tx *store.Tx, rep *UpgradeReport, ch changed) error {
	var err error
	if rep.TargetConfigs, err = targets.SealLegacy(tx); err != nil {
		return err
	}
	policies, err := upgradePolicies(tx, rep)
	if err != nil {
		return err
	}
	if err := upgradeActions(tx, rep, policies); err != nil {
		return err
	}
	// Previews are five-minute references whose stored digests were
	// unkeyed; an action citing one after the upgrade needs a new one.
	var previews []string
	if err := tx.ForEach(bucketPreviews, "", "", func(k string, _ []byte) error { previews = append(previews, k); return nil }); err != nil {
		return err
	}
	for _, k := range previews {
		if err := tx.Delete(bucketPreviews, k); err != nil {
			return err
		}
	}
	rep.Previews = len(previews)
	active := map[string]int{}
	if err := tx.ForEach(bucketActive, "", "", func(k string, _ []byte) error {
		active[k[:strings.IndexByte(k, 0)]]++
		return nil
	}); err != nil {
		return err
	}
	for target, n := range active {
		keep, err := s.reconcile(tx, target, false, ch)
		if err != nil {
			return err
		}
		rep.Revoked += n - len(keep)
	}
	return nil
}

func policyKey(policyID string, revision int) string {
	return fmt.Sprintf("%s\x00%08d", policyID, revision)
}

// upgradePolicies validates every policy revision and seals legacy ones in
// place. It returns the action ID each revision names, by storage key.
func upgradePolicies(tx *store.Tx, rep *UpgradeReport) (map[string]string, error) {
	var legacy []contract.GatewayPolicy
	owners := map[string]string{}
	err := tx.ForEach(bucketPolicyRevs, "", "", func(k string, raw []byte) error {
		name := strings.ReplaceAll(k, "\x00", "/")
		var pol contract.GatewayPolicy
		if store.IsSealedValue(raw) {
			id, rev, ok := strings.Cut(k, "\x00")
			var n int
			if _, err := fmt.Sscanf(rev, "%08d", &n); !ok || err != nil {
				return fmt.Errorf("policy revision key %s is malformed", name)
			}
			var found bool
			var err error
			if pol, found, err = policyRevision(tx, id, n); err != nil || !found {
				return fmt.Errorf("policy revision %s: %v", name, err)
			}
		} else {
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if len(raw) == 0 || raw[0] != '{' || dec.Decode(&pol) != nil {
				return fmt.Errorf("policy revision %s is neither sealed nor a legacy policy revision", name)
			}
			legacy = append(legacy, pol)
		}
		if pol.Format != contract.FormatGatewayPolicy || policyKey(pol.PolicyID, pol.Revision) != k || pol.Validate() != nil || !contract.ValidID("ac", pol.ActionID) {
			return fmt.Errorf("policy revision %s is not a valid policy revision for its key", name)
		}
		owners[k] = pol.ActionID
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, pol := range legacy {
		if err := SavePolicyRevision(tx, pol); err != nil {
			return nil, err
		}
	}
	rep.PolicyRevisions = len(legacy)
	return owners, nil
}

// legacyRequestDigest is the unkeyed idempotency digest earlier builds used.
func legacyRequestDigest(r *contract.ActionRequest) string {
	data, _ := json.Marshal(r)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// legacyProbeURL matches the "<Op> "<URL>": " prefix net/http put on
// transport errors, which earlier builds stored in probe observations.
var legacyProbeURL = regexp.MustCompile(`^[A-Z][a-z]+ "[^"]*": `)

// validAction checks an action record against its storage key and the
// action contract, as the API would serve it with its request opened.
func validAction(key string, rec *actionRecord) error {
	if rec.ActionID != key {
		return fmt.Errorf("action stored under %s names %q", key, rec.ActionID)
	}
	data, err := json.Marshal(rec.Action)
	if err != nil {
		return err
	}
	if err := contract.DecodeBytes(data, &contract.Action{}); err != nil {
		return fmt.Errorf("action %s does not match the action contract: %v", key, err)
	}
	switch {
	case rec.CreatedAt.IsZero() || !contract.KnownState(rec.State):
		return fmt.Errorf("action %s has no creation time or an unknown state %q", key, rec.State)
	case rec.Origin == "agent_request" && (rec.Request == nil || rec.Request.Target != rec.Target || rec.Request.Type != rec.Type || rec.Request.Mode != rec.Mode):
		return fmt.Errorf("action %s does not carry the request it was created from", key)
	case rec.Request != nil && rec.Request.Validate() != nil:
		return fmt.Errorf("action %s carries an invalid %s request: %v", key, rec.Type, rec.Request.Validate())
	case rec.Origin == "operator_restore" && (rec.Request != nil || rec.RestoredFrom == ""):
		return fmt.Errorf("operator-restored action %s is malformed", key)
	case rec.State == contract.StateDenied && rec.Denial == nil:
		return fmt.Errorf("denied action %s records no denial", key)
	case rec.State != contract.StateRequested && rec.State != contract.StateDenied && (rec.PolicyID == "" || rec.AuthorizedAt == nil || rec.ExpiresAt == nil):
		return fmt.Errorf("authorized action %s names no policy revision or lease", key)
	}
	return nil
}

// upgradeActions validates every action and idempotency entry, then seals
// plaintext requests, moves unkeyed request digests (and the idempotency
// keys bound to them) to keyed digests, classifies the impact basis of
// authorized actions that have none, and redacts probe URLs.
func upgradeActions(tx *store.Tx, rep *UpgradeReport, policies map[string]string) error {
	var recs []*actionRecord
	all := map[string]*actionRecord{}
	rekeyed := map[string]string{} // action ID -> unkeyed digest it replaced
	err := tx.ForEach(bucketActions, "", "", func(key string, raw []byte) error {
		rec := &actionRecord{}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(rec); err != nil {
			return fmt.Errorf("action %s is not an action record: %v", key, err)
		}
		if rec.ActionID != key {
			return fmt.Errorf("action stored under %s names %q", key, rec.ActionID)
		}
		changed := false
		switch {
		case rec.Request != nil && rec.SealedRequest == nil:
			rep.ActionRequests++
			changed = true // putAction seals it
		case rec.Request != nil:
			return fmt.Errorf("action %s holds both a plaintext and a sealed request", key)
		default:
			if err := openRequest(tx, rec); err != nil {
				return err
			}
		}
		if err := validAction(key, rec); err != nil {
			return err
		}
		if rec.PolicyID != "" && policies[policyKey(rec.PolicyID, rec.PolicyRevision)] != key {
			return fmt.Errorf("action %s names policy revision %s/%d, which does not name it", key, rec.PolicyID, rec.PolicyRevision)
		}
		all[key] = rec
		if rec.Request != nil && rec.RequestDigest == legacyRequestDigest(rec.Request) {
			rekeyed[rec.ActionID] = rec.RequestDigest
			rec.RequestDigest = requestDigest(tx.Store(), rec.Request)
			rep.RequestDigests++
			changed = true
		}
		if rec.ImpactBasis == "" && rec.AuthorizedAt != nil {
			rec.ImpactBasis = "not_charged"
			if rec.Type == contract.ActionRequestDeny && rec.Mode == contract.ModeEnforce {
				rec.ImpactBasis = "measured"
				if rec.Impact == nil || rec.Impact.State != "sufficient" {
					// Unknown impact is not charged as a fraction; it is
					// counted against the target's waiver instead.
					rec.ImpactBasis, rec.ImpactCharged = "unknown_waived", 0
				}
			}
			rep.ImpactBases++
			changed = true
		}
		for _, v := range []*contract.Verification{rec.Verification, rec.ReleaseVerification} {
			if v == nil {
				continue
			}
			for i := range v.Probes {
				if e := legacyProbeURL.ReplaceAllString(v.Probes[i].Error, ""); e != v.Probes[i].Error {
					v.Probes[i].Error = e
					rep.ProbeErrors++
					changed = true
				}
			}
		}
		if changed {
			recs = append(recs, rec)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for k, actionID := range policies {
		if all[actionID] == nil {
			return fmt.Errorf("policy revision %s names action %s, which does not exist", strings.ReplaceAll(k, "\x00", "/"), actionID)
		}
	}
	type idem struct {
		key   string
		entry idemEntry
	}
	var keys []idem
	if err := tx.ForEach(bucketIdem, "", "", func(k string, raw []byte) error {
		var e idemEntry
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		principal, idemKey, ok := strings.Cut(k, "\x00")
		if err := dec.Decode(&e); err != nil || !ok || len(e.Digest) != 64 {
			return fmt.Errorf("idempotency entry %q is malformed", k)
		}
		rec := all[e.ActionID]
		if rec == nil || rec.Owner != principal || rec.Request == nil || rec.Request.IdempotencyKey != idemKey {
			return fmt.Errorf("idempotency entry %q does not name an action of its principal under that key", k)
		}
		if old, ok := rekeyed[e.ActionID]; ok && e.Digest == old {
			keys = append(keys, idem{k, e})
		}
		return nil
	}); err != nil {
		return err
	}
	for _, rec := range recs {
		if err := putAction(tx, rec); err != nil {
			return err
		}
	}
	for _, k := range keys {
		k.entry.Digest = all[k.entry.ActionID].RequestDigest
		if err := tx.Put(bucketIdem, k.key, k.entry); err != nil {
			return err
		}
	}
	rep.IdempotencyKeys = len(keys)
	return nil
}
