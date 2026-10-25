package action

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/targets"
)

// One-time catalog upgrade (PF-12 R2-02).
//
// Builds before the PF-12 custody corrections stored action requests,
// compiled policy revisions and labeled target samples in plaintext, used
// unkeyed SHA-256 request digests and recorded no impact basis. Readers now
// accept only the sealed, keyed forms. UpgradeCatalog converts an older
// catalog in one transaction before the platform serves. It is versioned by
// a marker and runs once. Each record is classified by its structure (a
// sealed value starts with the seal header; a legacy one is JSON of the
// expected shape and identity), never by falling back to plaintext after an
// authentication failure. A record that is neither stops the upgrade: the
// transaction is discarded, nothing changes and the platform does not start.
const upgradeMarker = "sealed-records"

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
}

// UpgradeCatalog runs the one-time upgrade if the catalog has not had it.
// Afterwards every active control is revalidated under the current
// contract, so an upgraded control is not grandfathered (for example, one
// admitted with unknown impact before the target waiver existed).
func (s *Service) UpgradeCatalog() (UpgradeReport, error) {
	var rep UpgradeReport
	ch := changed{}
	err := s.store.Update(func(tx *store.Tx) error {
		rep = UpgradeReport{}
		if tx.GetRaw(bucketMigrations, upgradeMarker) != nil {
			return nil
		}
		rep.Ran = true
		var err error
		if rep.TargetConfigs, err = targets.SealLegacy(tx); err != nil {
			return err
		}
		if rep.PolicyRevisions, err = upgradePolicies(tx); err != nil {
			return err
		}
		if err := upgradeActions(tx, &rep); err != nil {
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
		return tx.PutRaw(bucketMigrations, upgradeMarker, []byte("1"))
	})
	if err != nil {
		return UpgradeReport{}, fmt.Errorf("catalog upgrade: %w; nothing was changed", err)
	}
	s.notify(ch)
	return rep, nil
}

// upgradePolicies seals legacy policy revisions in place.
func upgradePolicies(tx *store.Tx) (int, error) {
	var legacy []contract.GatewayPolicy
	err := tx.ForEach(bucketPolicyRevs, "", "", func(k string, raw []byte) error {
		if store.IsSealedValue(raw) {
			return nil
		}
		var pol contract.GatewayPolicy
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if len(raw) == 0 || raw[0] != '{' || dec.Decode(&pol) != nil || pol.Format != contract.FormatGatewayPolicy ||
			fmt.Sprintf("%s\x00%08d", pol.PolicyID, pol.Revision) != k || pol.Validate() != nil {
			return fmt.Errorf("policy revision %s is neither sealed nor a legacy policy revision", strings.ReplaceAll(k, "\x00", "/"))
		}
		legacy = append(legacy, pol)
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, pol := range legacy {
		if err := SavePolicyRevision(tx, pol); err != nil {
			return 0, err
		}
	}
	return len(legacy), nil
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

// upgradeActions seals plaintext requests, moves unkeyed request digests
// (and the idempotency keys bound to them) to keyed digests, classifies the
// impact basis of authorized actions that have none, and redacts probe URLs.
func upgradeActions(tx *store.Tx, rep *UpgradeReport) error {
	var recs []*actionRecord
	rekeyed := map[string]string{} // action ID -> unkeyed digest it replaced
	err := tx.ForEach(bucketActions, "", "", func(_ string, raw []byte) error {
		rec := &actionRecord{}
		if err := json.Unmarshal(raw, rec); err != nil {
			return err
		}
		changed := false
		switch {
		case rec.Request != nil && rec.SealedRequest == nil:
			rep.ActionRequests++
			changed = true // putAction seals it
		case rec.Request != nil:
			return fmt.Errorf("action %s holds both a plaintext and a sealed request", rec.ActionID)
		default:
			if err := openRequest(tx, rec); err != nil {
				return err
			}
		}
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
	for _, rec := range recs {
		if err := putAction(tx, rec); err != nil {
			return err
		}
	}
	type idem struct {
		key   string
		entry idemEntry
	}
	var keys []idem
	if err := tx.ForEach(bucketIdem, "", "", func(k string, raw []byte) error {
		var e idemEntry
		if err := json.Unmarshal(raw, &e); err != nil {
			return err
		}
		if old, ok := rekeyed[e.ActionID]; ok && e.Digest == old {
			keys = append(keys, idem{k, e})
		}
		return nil
	}); err != nil {
		return err
	}
	for _, k := range keys {
		rec, err := getAction(tx, k.entry.ActionID)
		if err != nil {
			return err
		}
		k.entry.Digest = rec.RequestDigest
		if err := tx.Put(bucketIdem, k.key, k.entry); err != nil {
			return err
		}
	}
	rep.IdempotencyKeys = len(keys)
	return nil
}
