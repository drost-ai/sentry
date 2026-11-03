// Package assessments stores agent assessments in the catalog (PF-07,
// PF-12 R3-01).
//
// An assessment's summary is the submitting agent's own text, and agents
// quote evidence when they explain a conclusion, so it gets evidence custody:
// the summary and the agent's name and version are sealed with authenticated
// encryption bound to the assessment and its target. Only safe metadata
// (IDs, target, principal, grant, incident reference, citations, verdict,
// confidence, timestamps) stays in plaintext for listing and indexing.
package assessments

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

const (
	// Bucket holds assessments by ID.
	Bucket = "assessments"
	// IdemBucket maps principal\x00idempotency key to an IdemEntry.
	IdemBucket = "assessment_idempotency"
	maxContent = 1 << 16
)

// IdemEntry binds an idempotency key to the assessment it created and the
// keyed digest of the request.
type IdemEntry struct {
	AssessmentID string `json:"assessment_id"`
	Digest       string `json:"digest"`
}

// stored is the catalog form: the contract fields with the agent's text
// emptied, plus that text sealed.
type stored struct {
	contract.Assessment
	SealedContent []byte `json:"sealed_content,omitempty"`
}

// content is the sealed part of an assessment.
type content struct {
	Summary      string `json:"summary"`
	AgentName    string `json:"agent_name"`
	AgentVersion string `json:"agent_version"`
}

func sealContext(target, id string) string { return "assessment/" + target + "/" + id }

// Put stores a with its content sealed.
func Put(tx *store.Tx, a contract.Assessment) error {
	data, err := json.Marshal(content{Summary: a.Summary, AgentName: a.AgentName, AgentVersion: a.AgentVersion})
	if err != nil {
		return err
	}
	rec := stored{Assessment: a}
	rec.Summary, rec.AgentName, rec.AgentVersion = "", "", ""
	if rec.SealedContent, err = tx.SealValue(sealContext(a.Target, a.AssessmentID), data); err != nil {
		return err
	}
	if err := tx.ProtectEvidence("assessment", a.AssessmentID, a.Target, a.Citations); err != nil {
		return err
	}
	return tx.Put(Bucket, a.AssessmentID, rec)
}

// Get returns the assessment with its content opened. Content that is not
// sealed, or does not authenticate for this assessment and target, is an
// error, never a plaintext fallback.
func Get(tx *store.Tx, id string) (contract.Assessment, bool, error) {
	var rec stored
	found, err := tx.Get(Bucket, id, &rec)
	if err != nil || !found {
		return contract.Assessment{}, found, err
	}
	a, err := open(tx, id, rec)
	return a, err == nil, err
}

func open(tx *store.Tx, key string, rec stored) (contract.Assessment, error) {
	a := rec.Assessment
	if a.AssessmentID != key {
		return contract.Assessment{}, fmt.Errorf("assessment stored under %s names %s", key, a.AssessmentID)
	}
	if rec.SealedContent == nil || a.Summary != "" || a.AgentName != "" || a.AgentVersion != "" {
		// Only the one-time catalog upgrade reads the legacy form.
		return contract.Assessment{}, fmt.Errorf("assessment %s has no sealed content; the catalog was not upgraded", key)
	}
	data, err := tx.OpenValue(sealContext(a.Target, a.AssessmentID), rec.SealedContent, maxContent)
	if err != nil {
		return contract.Assessment{}, fmt.Errorf("assessment %s content failed authentication: %w", key, err)
	}
	var c content
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return contract.Assessment{}, fmt.Errorf("assessment %s content: %w", key, err)
	}
	a.Summary, a.AgentName, a.AgentVersion = c.Summary, c.AgentName, c.AgentVersion
	return a, nil
}

// decodeStrict decodes a stored value, rejecting unknown fields.
func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// valid checks an assessment as the API would serve it: the contract schema
// and the identity, target and principal it must have.
func valid(key string, a contract.Assessment) error {
	data, err := json.Marshal(a)
	if err != nil {
		return err
	}
	if err := contract.DecodeBytes(data, &contract.Assessment{}); err != nil {
		return fmt.Errorf("assessment %s does not match the assessment contract: %v", key, err)
	}
	if a.AssessmentID != key || a.Format != contract.FormatAssessment || !contract.ValidName(a.Target) || a.RecordedAt.IsZero() || len(a.Citations) == 0 || a.Summary == "" ||
		(a.IncidentID == "") != (a.IncidentRevision == 0) {
		return fmt.Errorf("assessment %s is not a complete assessment for its key", key)
	}
	return nil
}

// SealLegacy is the assessment step of the one-time catalog upgrade, run
// before the platform serves. Every assessment and idempotency entry is
// validated against its storage key; legacy assessments (plaintext content)
// are sealed in place and sealed ones must authenticate. Any record that is
// neither form, or is inconsistent with its key, fails the step, and the
// caller discards the whole transaction.
func SealLegacy(tx *store.Tx) (int, error) {
	var legacy []contract.Assessment
	principals := map[string]string{} // assessment ID -> principal
	if err := tx.ForEach(Bucket, "", "", func(key string, raw []byte) error {
		var rec stored
		if err := decodeStrict(raw, &rec); err != nil {
			return fmt.Errorf("assessment %s is not an assessment record: %v", key, err)
		}
		a := rec.Assessment
		if rec.SealedContent == nil {
			legacy = append(legacy, a)
		} else {
			var err error
			if a, err = open(tx, key, rec); err != nil {
				return err
			}
		}
		if err := valid(key, a); err != nil {
			return err
		}
		principals[key] = a.Principal
		return nil
	}); err != nil {
		return 0, err
	}
	if err := tx.ForEach(IdemBucket, "", "", func(key string, raw []byte) error {
		var e IdemEntry
		principal, idemKey, ok := bytes.Cut([]byte(key), []byte{0})
		if err := decodeStrict(raw, &e); err != nil || !ok || len(idemKey) == 0 || len(e.Digest) != 64 {
			return fmt.Errorf("assessment idempotency entry %q is malformed", key)
		}
		if owner, found := principals[e.AssessmentID]; !found || owner != string(principal) {
			return fmt.Errorf("assessment idempotency entry %q does not name an assessment of its principal", key)
		}
		return nil
	}); err != nil {
		return 0, err
	}
	for _, a := range legacy {
		if err := Put(tx, a); err != nil {
			return 0, err
		}
	}
	return len(legacy), nil
}

// IndexMetadataReferences builds protection for pre-schema5 assessments.
func IndexMetadataReferences(tx *store.Tx, id string) error {
	a, found, err := Get(tx, id)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("missing assessment metadata reference %s", id)
	}
	return tx.ProtectEvidence("assessment", id, a.Target, a.Citations)
}
