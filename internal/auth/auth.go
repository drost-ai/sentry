// Package auth implements platform-owned authentication and authorization:
// machine principals with random bearer tokens, the out-of-band admin
// bootstrap, and admin-issued standing grants. Every check runs server-side
// against the catalog; clients cannot mint, widen or extend authority.
package auth

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/credential"
	"github.com/drost-ai/sentry/internal/store"
)

// Buckets owned by this package.
const (
	bucketPrincipals  = "principals"
	bucketTokenIndex  = "principal_tokens"
	bucketGrants      = "grants"
	bucketGrantHead   = "grant_head"
	bucketGrantsByPri = "grants_by_principal"
)

type principalRecord struct {
	contract.Principal
	TokenSHA256 string `json:"token_sha256"`
}

// Service is the auth service over a store.
type Service struct {
	s *store.Store
}

// New returns an auth service.
func New(s *store.Store) *Service { return &Service{s: s} }

// NewToken returns a fresh token for role and its SHA-256 hex digest.
func NewToken(role string) (token, digest string) { return credential.NewToken(role) }

// TokenDigest is the stored form of a token.
func TokenDigest(token string) string { return credential.Digest(token) }

func hint(token string) string {
	// "sst_<prefix>_" plus the first 4 characters: enough to tell tokens
	// apart in listings, far too little to guess one.
	// Tokens are "sst_" + role prefix + "_" + base64url; the random part may
	// itself contain '_', so split after the fixed prefix only.
	i := strings.IndexByte(token[4:], '_') + 4
	return token[:i+1] + token[i+1:i+5]
}

// ErrBootstrapMismatch means an admin exists with a different credential.
var ErrBootstrapMismatch = errors.New("an admin principal already exists with a different credential; use the documented local recovery to replace it")

// BootstrapAdmin creates the installation's admin principal from the SHA-256
// digest of a token generated out of band (by drostctl). It is idempotent for
// the same digest. With replace=true (local recovery by the host owner, with
// the platform stopped), an existing admin's credential is replaced.
func (a *Service) BootstrapAdmin(tokenSHA256 string, replace bool) (contract.Principal, error) {
	if len(tokenSHA256) != 64 {
		return contract.Principal{}, errors.New("admin token digest must be 64 hex characters")
	}
	if _, err := hex.DecodeString(tokenSHA256); err != nil {
		return contract.Principal{}, errors.New("admin token digest must be hex")
	}
	var out contract.Principal
	err := a.s.Update(func(tx *store.Tx) error {
		var existing *principalRecord
		err := tx.ForEach(bucketPrincipals, "", "", func(_ string, raw []byte) error {
			var rec principalRecord
			if err := json.Unmarshal(raw, &rec); err != nil {
				return err
			}
			if rec.Role == contract.RoleAdmin && rec.Status == "active" {
				existing = &rec
				return store.ErrStop
			}
			return nil
		})
		if err != nil {
			return err
		}
		now := a.s.Now()
		if existing != nil {
			if subtle.ConstantTimeCompare([]byte(existing.TokenSHA256), []byte(tokenSHA256)) == 1 {
				out = existing.Principal
				return nil
			}
			if !replace {
				return ErrBootstrapMismatch
			}
			if err := tx.Delete(bucketTokenIndex, existing.TokenSHA256); err != nil {
				return err
			}
			existing.TokenSHA256 = tokenSHA256
			existing.TokenHint = "sst_adm_****"
			existing.Credential++
			existing.RotatedAt = &now
			if err := tx.Put(bucketPrincipals, existing.PrincipalID, existing); err != nil {
				return err
			}
			out = existing.Principal
			if err := tx.PutRaw(bucketTokenIndex, tokenSHA256, []byte(existing.PrincipalID)); err != nil {
				return err
			}
			return tx.Audit(contract.AuditEntry{Principal: existing.PrincipalID, Operation: "admin.recover", Outcome: "allowed"})
		}
		rec := principalRecord{
			Principal: contract.Principal{
				PrincipalID: contract.NewID("pr"), Name: "admin", Role: contract.RoleAdmin, Status: "active",
				TokenHint: "sst_adm_****", CreatedAt: now, Credential: 1,
			},
			TokenSHA256: tokenSHA256,
		}
		if err := tx.Put(bucketPrincipals, rec.PrincipalID, rec); err != nil {
			return err
		}
		if err := tx.PutRaw(bucketTokenIndex, tokenSHA256, []byte(rec.PrincipalID)); err != nil {
			return err
		}
		out = rec.Principal
		return tx.Audit(contract.AuditEntry{Principal: rec.PrincipalID, Operation: "admin.bootstrap", Outcome: "allowed"})
	})
	return out, err
}

// ErrUnauthenticated is returned for missing, malformed, unknown or revoked
// tokens. Callers must not distinguish these cases to the client.
var ErrUnauthenticated = contract.Errorf(contract.ErrUnauthenticated, "a valid bearer token is required")

// Authenticate resolves a bearer token to an active principal.
func (a *Service) Authenticate(token string) (contract.Principal, error) {
	if len(token) < 20 || len(token) > 80 || !strings.HasPrefix(token, "sst_") {
		return contract.Principal{}, ErrUnauthenticated
	}
	digest := TokenDigest(token)
	var out contract.Principal
	err := a.s.View(func(tx *store.Tx) error {
		id := tx.GetRaw(bucketTokenIndex, digest)
		if id == nil {
			return ErrUnauthenticated
		}
		var rec principalRecord
		found, err := tx.Get(bucketPrincipals, string(id), &rec)
		if err != nil {
			return err
		}
		if !found || rec.Status != "active" || subtle.ConstantTimeCompare([]byte(rec.TokenSHA256), []byte(digest)) != 1 {
			return ErrUnauthenticated
		}
		out = rec.Principal
		return nil
	})
	return out, err
}

// ProducerPrincipalExists reports whether an active producer principal is
// bound to target and producer (sensor sources may not reuse its name).
func (a *Service) ProducerPrincipalExists(tx *store.Tx, target, producer string) (bool, error) {
	exists := false
	err := tx.ForEach(bucketPrincipals, "", "", func(_ string, raw []byte) error {
		var rec principalRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.Status == "active" && rec.Role == contract.RoleProducer && rec.Target == target && rec.Producer == producer {
			exists = true
			return store.ErrStop
		}
		return nil
	})
	return exists, err
}

// CreatePrincipal creates a machine principal and returns its token once.
func (a *Service) CreatePrincipal(admin contract.Principal, req contract.CreatePrincipalRequest) (contract.IssuedCredential, error) {
	token, digest := NewToken(req.Role)
	var issued contract.IssuedCredential
	err := a.s.Update(func(tx *store.Tx) error {
		dup := false
		err := tx.ForEach(bucketPrincipals, "", "", func(_ string, raw []byte) error {
			var rec principalRecord
			if err := json.Unmarshal(raw, &rec); err != nil {
				return err
			}
			if rec.Name == req.Name && rec.Status == "active" {
				dup = true
				return store.ErrStop
			}
			return nil
		})
		if err != nil {
			return err
		}
		if dup {
			return contract.Errorf(contract.ErrConflict, "an active principal named %s already exists", req.Name)
		}
		// Producer and sensor producers share one evidence identity space
		// per target (E05): a sensor credential needs its registered sensor
		// source, and a producer may not take a sensor source's name.
		switch src, err := tx.SensorSource(req.Target, req.Producer); {
		case err != nil:
			return err
		case req.Role == contract.RoleSensor && src == nil:
			return contract.Errorf(contract.ErrConflict, "register sensor source %s for target %s before creating its credential", req.Producer, req.Target)
		case req.Role == contract.RoleProducer && src != nil:
			return contract.Errorf(contract.ErrConflict, "producer name %s is a registered sensor source of target %s", req.Producer, req.Target)
		}
		rec := principalRecord{
			Principal: contract.Principal{
				PrincipalID: contract.NewID("pr"), Name: req.Name, Role: req.Role, Target: req.Target, Producer: req.Producer,
				Status: "active", TokenHint: hint(token), CreatedAt: a.s.Now(), Credential: 1,
			},
			TokenSHA256: digest,
		}
		if err := tx.Put(bucketPrincipals, rec.PrincipalID, rec); err != nil {
			return err
		}
		if err := tx.PutRaw(bucketTokenIndex, digest, []byte(rec.PrincipalID)); err != nil {
			return err
		}
		issued = contract.IssuedCredential{Principal: rec.Principal, Token: token, Notice: contract.CredentialNotice}
		return tx.Audit(contract.AuditEntry{Principal: admin.PrincipalID, Operation: "principal.create", Subject: rec.PrincipalID, Target: req.Target, Outcome: "allowed"})
	})
	return issued, err
}

// RotatePrincipal issues a new token; the previous token stops working in
// the same transaction.
func (a *Service) RotatePrincipal(admin contract.Principal, principalID string) (contract.IssuedCredential, error) {
	var issued contract.IssuedCredential
	err := a.s.Update(func(tx *store.Tx) error {
		var rec principalRecord
		found, err := tx.Get(bucketPrincipals, principalID, &rec)
		if err != nil {
			return err
		}
		if !found {
			return contract.Errorf(contract.ErrNotFound, "principal not found")
		}
		if rec.Status != "active" {
			return contract.Errorf(contract.ErrConflict, "principal is revoked")
		}
		if rec.Role == contract.RoleAdmin {
			return contract.Errorf(contract.ErrConflict, "the admin credential is rotated through local recovery, not the API")
		}
		token, digest := NewToken(rec.Role)
		if err := tx.Delete(bucketTokenIndex, rec.TokenSHA256); err != nil {
			return err
		}
		now := a.s.Now()
		rec.TokenSHA256 = digest
		rec.TokenHint = hint(token)
		rec.Credential++
		rec.RotatedAt = &now
		if err := tx.Put(bucketPrincipals, rec.PrincipalID, rec); err != nil {
			return err
		}
		if err := tx.PutRaw(bucketTokenIndex, digest, []byte(rec.PrincipalID)); err != nil {
			return err
		}
		issued = contract.IssuedCredential{Principal: rec.Principal, Token: token, Notice: contract.CredentialNotice}
		return tx.Audit(contract.AuditEntry{Principal: admin.PrincipalID, Operation: "principal.rotate", Subject: rec.PrincipalID, Outcome: "allowed"})
	})
	return issued, err
}

// RotateSensorCredentials rotates, inside tx, the active sensor principal
// bound to each source (sensor enrollment) and returns the new tokens; the
// previous tokens stop working in the same transaction. Sources without
// an active sensor principal are returned in missing.
func (a *Service) RotateSensorCredentials(tx *store.Tx, sources []contract.SensorSource) (creds []contract.SensorCredential, missing []string, err error) {
	byBinding := map[string]principalRecord{}
	err = tx.ForEach(bucketPrincipals, "", "", func(_ string, raw []byte) error {
		var rec principalRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if rec.Status == "active" && rec.Role == contract.RoleSensor {
			byBinding[rec.Target+"\x00"+rec.Producer] = rec
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	now := a.s.Now()
	for _, src := range sources {
		rec, ok := byBinding[src.Target+"\x00"+src.Producer]
		if !ok {
			missing = append(missing, src.Target+"/"+src.Producer)
			continue
		}
		token, digest := NewToken(rec.Role)
		if err := tx.Delete(bucketTokenIndex, rec.TokenSHA256); err != nil {
			return nil, nil, err
		}
		rec.TokenSHA256, rec.TokenHint = digest, hint(token)
		rec.Credential++
		rec.RotatedAt = &now
		if err := tx.Put(bucketPrincipals, rec.PrincipalID, rec); err != nil {
			return nil, nil, err
		}
		if err := tx.PutRaw(bucketTokenIndex, digest, []byte(rec.PrincipalID)); err != nil {
			return nil, nil, err
		}
		creds = append(creds, contract.SensorCredential{Target: src.Target, Producer: src.Producer, PrincipalID: rec.PrincipalID, Token: token})
	}
	return creds, missing, nil
}

// RevokePrincipal revokes a principal and removes its token. onRevoke, when
// set, runs in the same transaction (the action service revalidates the
// principal's active controls there).
func (a *Service) RevokePrincipal(admin contract.Principal, principalID, reason string, onRevoke func(tx *store.Tx, p contract.Principal) error) (contract.Principal, error) {
	var out contract.Principal
	err := a.s.Update(func(tx *store.Tx) error {
		var rec principalRecord
		found, err := tx.Get(bucketPrincipals, principalID, &rec)
		if err != nil {
			return err
		}
		if !found {
			return contract.Errorf(contract.ErrNotFound, "principal not found")
		}
		if rec.Role == contract.RoleAdmin {
			return contract.Errorf(contract.ErrConflict, "the admin principal cannot be revoked through the API")
		}
		if rec.Status == "revoked" {
			out = rec.Principal
			return nil
		}
		now := a.s.Now()
		rec.Status = "revoked"
		rec.RevokedAt = &now
		if err := tx.Delete(bucketTokenIndex, rec.TokenSHA256); err != nil {
			return err
		}
		if err := tx.Put(bucketPrincipals, rec.PrincipalID, rec); err != nil {
			return err
		}
		out = rec.Principal
		if err := tx.Audit(contract.AuditEntry{Principal: admin.PrincipalID, Operation: "principal.revoke", Subject: rec.PrincipalID, Outcome: "allowed", Reason: reason}); err != nil {
			return err
		}
		if onRevoke != nil {
			return onRevoke(tx, rec.Principal)
		}
		return nil
	})
	return out, err
}

// Principal returns a principal by ID inside tx.
func Principal(tx *store.Tx, id string) (contract.Principal, bool, error) {
	var rec principalRecord
	found, err := tx.Get(bucketPrincipals, id, &rec)
	return rec.Principal, found, err
}

// ListPrincipals returns all principals without token material.
func (a *Service) ListPrincipals() ([]contract.Principal, error) {
	out := []contract.Principal{}
	err := a.s.View(func(tx *store.Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		out = out[:0]
		return tx.ForEach(bucketPrincipals, "", "", func(_ string, raw []byte) error {
			var rec principalRecord
			if err := json.Unmarshal(raw, &rec); err != nil {
				return err
			}
			out = append(out, rec.Principal)
			return nil
		})
	})
	return out, err
}

func grantKey(id string, revision int) string { return fmt.Sprintf("%s\x00%08d", id, revision) }

// CreateGrant issues revision 1 of a new standing grant.
func (a *Service) CreateGrant(admin contract.Principal, spec contract.GrantSpec) (contract.Grant, error) {
	var out contract.Grant
	err := a.s.Update(func(tx *store.Tx) error {
		grantee, found, err := Principal(tx, spec.Principal)
		if err != nil {
			return err
		}
		if !found || grantee.Status != "active" {
			return contract.Errorf(contract.ErrNotFound, "grantee principal not found or revoked")
		}
		if err := spec.Validate(grantee.Role); err != nil {
			return contract.Errorf(contract.ErrInvalidRequest, "%s", err.Error())
		}
		out = contract.Grant{GrantID: contract.NewID("gr"), Revision: 1, Status: "active", IssuedBy: admin.PrincipalID, IssuedAt: a.s.Now(), GrantSpec: spec}
		if err := putGrant(tx, out); err != nil {
			return err
		}
		if err := tx.PutRaw(bucketGrantsByPri, spec.Principal+"\x00"+out.GrantID, nil); err != nil {
			return err
		}
		return grantChanged(tx, admin, out, "grant.create", "")
	})
	return out, err
}

// ReviseGrant replaces the current revision with a new one. The previous
// revision becomes superseded; actions citing it are rejected as stale.
// onChange, when set, runs in the same transaction with both revisions (the
// action service revalidates controls issued under the grant there).
func (a *Service) ReviseGrant(admin contract.Principal, grantID string, spec contract.GrantSpec, onChange func(tx *store.Tx, prev, next contract.Grant) error) (contract.Grant, error) {
	var out contract.Grant
	err := a.s.Update(func(tx *store.Tx) error {
		current, found, err := CurrentGrant(tx, grantID)
		if err != nil {
			return err
		}
		if !found {
			return contract.Errorf(contract.ErrNotFound, "grant not found")
		}
		if current.Status != "active" {
			return contract.Errorf(contract.ErrConflict, "grant is %s", current.Status)
		}
		if spec.Principal != current.Principal {
			return contract.Errorf(contract.ErrConflict, "a revision cannot change the grantee")
		}
		grantee, _, err := Principal(tx, spec.Principal)
		if err != nil {
			return err
		}
		if err := spec.Validate(grantee.Role); err != nil {
			return contract.Errorf(contract.ErrInvalidRequest, "%s", err.Error())
		}
		current.Status = "superseded"
		if err := putGrant(tx, current); err != nil {
			return err
		}
		out = contract.Grant{GrantID: grantID, Revision: current.Revision + 1, Status: "active", IssuedBy: admin.PrincipalID, IssuedAt: a.s.Now(), GrantSpec: spec}
		if err := putGrant(tx, out); err != nil {
			return err
		}
		if err := grantChanged(tx, admin, out, "grant.revise", ""); err != nil {
			return err
		}
		if onChange != nil {
			return onChange(tx, current, out)
		}
		return nil
	})
	return out, err
}

// RevokeGrant revokes the current revision. The hook runs in the same
// transaction so dependent controls are released atomically.
func (a *Service) RevokeGrant(admin contract.Principal, grantID, reason string, onRevoke func(tx *store.Tx, g contract.Grant) error) (contract.Grant, error) {
	var out contract.Grant
	err := a.s.Update(func(tx *store.Tx) error {
		current, found, err := CurrentGrant(tx, grantID)
		if err != nil {
			return err
		}
		if !found {
			return contract.Errorf(contract.ErrNotFound, "grant not found")
		}
		if current.Status == "revoked" {
			out = current
			return nil
		}
		now := a.s.Now()
		current.Status = "revoked"
		current.RevokedAt = &now
		current.Reason = reason
		if err := putGrant(tx, current); err != nil {
			return err
		}
		out = current
		if err := grantChanged(tx, admin, current, "grant.revoke", reason); err != nil {
			return err
		}
		if onRevoke != nil {
			return onRevoke(tx, current)
		}
		return nil
	})
	return out, err
}

func putGrant(tx *store.Tx, g contract.Grant) error {
	if err := tx.Put(bucketGrants, grantKey(g.GrantID, g.Revision), g); err != nil {
		return err
	}
	return tx.Put(bucketGrantHead, g.GrantID, g.Revision)
}

func grantChanged(tx *store.Tx, admin contract.Principal, g contract.Grant, op, reason string) error {
	if err := tx.Audit(contract.AuditEntry{Principal: admin.PrincipalID, Operation: op, Subject: g.GrantID, Outcome: "allowed", Reason: reason}); err != nil {
		return err
	}
	data, err := json.Marshal(map[string]any{"grant_id": g.GrantID, "revision": g.Revision, "status": g.Status, "principal": g.Principal})
	if err != nil {
		return err
	}
	for _, target := range g.Targets {
		if _, err := tx.AppendEvent(contract.Event{Type: contract.EventGrantChanged, Target: target, Subject: contract.Subject{Kind: "grant", ID: g.GrantID, Revision: g.Revision}, Data: data}); err != nil {
			return err
		}
	}
	return nil
}

// CurrentGrant returns the head revision of a grant.
func CurrentGrant(tx *store.Tx, grantID string) (contract.Grant, bool, error) {
	var head int
	found, err := tx.Get(bucketGrantHead, grantID, &head)
	if err != nil || !found {
		return contract.Grant{}, false, err
	}
	var g contract.Grant
	found, err = tx.Get(bucketGrants, grantKey(grantID, head), &g)
	return g, found, err
}

// GrantsFor returns the head revision of every grant issued to principal.
func GrantsFor(tx *store.Tx, principal string) ([]contract.Grant, error) {
	out := []contract.Grant{}
	err := tx.ForEach(bucketGrantsByPri, principal+"\x00", "", func(k string, _ []byte) error {
		g, found, err := CurrentGrant(tx, k[len(principal)+1:])
		if err != nil {
			return err
		}
		if found {
			out = append(out, g)
		}
		return nil
	})
	return out, err
}

// AllGrants returns every grant revision (admin listing).
func (a *Service) AllGrants() ([]contract.Grant, error) {
	out := []contract.Grant{}
	err := a.s.View(func(tx *store.Tx) error {
		// A read is run again on a fresh snapshot if a group slot it had
		// not read yet was retired under it (Store.View): start over.
		out = out[:0]
		return tx.ForEach(bucketGrants, "", "", func(_ string, raw []byte) error {
			var g contract.Grant
			if err := json.Unmarshal(raw, &g); err != nil {
				return err
			}
			out = append(out, g)
			return nil
		})
	})
	return out, err
}

// Scope is a reader/defender principal's effective authority at one instant.
type Scope struct {
	Principal contract.Principal
	Grants    []contract.Grant // active, effective head revisions
	At        time.Time
}

// LoadScope computes the effective grants of p at now.
func LoadScope(tx *store.Tx, p contract.Principal, now time.Time) (Scope, error) {
	scope := Scope{Principal: p, At: now, Grants: []contract.Grant{}}
	if p.Role != contract.RoleReader && p.Role != contract.RoleDefender && p.Role != contract.RoleCustodian {
		return scope, nil
	}
	all, err := GrantsFor(tx, p.PrincipalID)
	if err != nil {
		return scope, err
	}
	for _, g := range all {
		if g.EffectiveAt(now) == nil {
			scope.Grants = append(scope.Grants, g)
		}
	}
	return scope, nil
}

// Targets returns every target in scope.
func (s Scope) Targets() []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range s.Grants {
		for _, t := range g.Targets {
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	return out
}

// CoversTarget reports whether any effective grant covers target.
func (s Scope) CoversTarget(target string) bool {
	for _, g := range s.Grants {
		if g.CoversTarget(target) {
			return true
		}
	}
	return false
}

// RequireTarget fails unless target is in scope.
func (s Scope) RequireTarget(target string) error {
	if len(s.Grants) == 0 {
		return contract.Errorf(contract.ErrNoGrant, "no active grant")
	}
	if !s.CoversTarget(target) {
		return contract.Errorf(contract.ErrTargetOutOfScope, "target is outside the caller's grants")
	}
	return nil
}

// RequireCapability returns an effective grant covering target with
// capability c.
func (s Scope) RequireCapability(target, c string) (contract.Grant, error) {
	if err := s.RequireTarget(target); err != nil {
		return contract.Grant{}, err
	}
	for _, g := range s.Grants {
		if g.CoversTarget(target) && g.Has(c) {
			return g, nil
		}
	}
	code := contract.ErrCapabilityNotGranted
	if c == contract.CapRawRead {
		code = contract.ErrRawReadNotGranted
	}
	return contract.Grant{}, contract.Errorf(code, "no grant on this target includes %s", c)
}

// ResolveGrant validates that the caller cites the current, effective
// revision of one of its own grants. It distinguishes revoked, expired,
// superseded and foreign grants with stable codes.
func ResolveGrant(tx *store.Tx, p contract.Principal, grantID string, revision int, now time.Time) (contract.Grant, error) {
	current, found, err := CurrentGrant(tx, grantID)
	if err != nil {
		return contract.Grant{}, err
	}
	if !found || current.Principal != p.PrincipalID {
		// A grant belonging to someone else is indistinguishable from a
		// forged identifier.
		return contract.Grant{}, contract.Errorf(contract.ErrNoGrant, "grant not found for this principal")
	}
	if current.Status == "revoked" {
		return contract.Grant{}, contract.Errorf(contract.ErrGrantRevoked, "grant is revoked")
	}
	if current.Revision != revision {
		return contract.Grant{}, contract.Errorf(contract.ErrGrantMismatch, "grant revision %d is not current (current is %d)", revision, current.Revision).WithDetail("current_revision", fmt.Sprint(current.Revision))
	}
	if err := current.EffectiveAt(now); err != nil {
		return contract.Grant{}, err
	}
	return current, nil
}
