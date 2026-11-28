// Package investigations stores agents' investigation records in the
// catalog.
//
// An investigation record is an agent's own account of how it worked on an
// incident: what it reasoned, which tools it ran and what they returned. That
// text quotes evidence at length, so it gets evidence custody like an
// assessment's summary: the steps, the note, the model name and the agent's
// name and version are sealed with authenticated encryption bound to the
// record and its target. Only safe metadata (IDs, target, principal, grant,
// incident reference, outcome, counts, timestamps) stays in plaintext.
package investigations

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

const (
	// Bucket holds investigation records by ID.
	Bucket = "investigations"
	// IdemBucket maps principal\x00idempotency key to an IdemEntry.
	IdemBucket = "investigation_idempotency"
	// IndexBucket lists an incident's records in the order they were
	// recorded: incident ID \x00 recorded-at \x00 investigation ID.
	IndexBucket = "investigations_by_incident"
	// A request is at most contract.MaxJSONRequestBytes; the sealed content
	// is a part of it.
	maxContent = 2 << 20
	// stamp sorts as text in time order.
	stamp = "20060102T150405.000000000Z"
)

// IdemEntry binds an idempotency key to the record it created and the keyed
// digest of the request.
type IdemEntry struct {
	InvestigationID string `json:"investigation_id"`
	Digest          string `json:"digest"`
}

// stored is the catalog form: the contract fields with the agent's text
// emptied, plus that text sealed.
type stored struct {
	contract.Investigation
	SealedContent []byte `json:"sealed_content"`
}

// content is the sealed part of a record.
type content struct {
	Note         string                       `json:"note"`
	Model        string                       `json:"model"`
	AgentName    string                       `json:"agent_name"`
	AgentVersion string                       `json:"agent_version"`
	Steps        []contract.InvestigationStep `json:"steps"`
}

func sealContext(target, id string) string { return "investigation/" + target + "/" + id }

func indexKey(v contract.Investigation) string {
	return v.IncidentID + "\x00" + v.RecordedAt.UTC().Format(stamp) + "\x00" + v.InvestigationID
}

// Put stores v with its content sealed and lists it under its incident.
func Put(tx *store.Tx, v contract.Investigation) error {
	data, err := json.Marshal(content{Note: v.Note, Model: v.Model, AgentName: v.AgentName, AgentVersion: v.AgentVersion, Steps: v.Steps})
	if err != nil {
		return err
	}
	rec := stored{Investigation: v}
	rec.Note, rec.Model, rec.AgentName, rec.AgentVersion, rec.Steps, rec.AccessAudit = "", "", "", "", nil, ""
	if rec.SealedContent, err = tx.SealValue(sealContext(v.Target, v.InvestigationID), data); err != nil {
		return err
	}
	if err := tx.Put(Bucket, v.InvestigationID, rec); err != nil {
		return err
	}
	return tx.PutRaw(IndexBucket, indexKey(v), []byte(v.InvestigationID))
}

// Get returns the record with its content opened, steps included. Content
// that does not authenticate for this record and target is an error, never
// a plaintext fallback.
func Get(tx *store.Tx, id string) (contract.Investigation, bool, error) {
	var rec stored
	found, err := tx.Get(Bucket, id, &rec)
	if err != nil || !found {
		return contract.Investigation{}, found, err
	}
	v := rec.Investigation
	if v.InvestigationID != id {
		return contract.Investigation{}, false, fmt.Errorf("investigation stored under %s names %s", id, v.InvestigationID)
	}
	data, err := tx.OpenValue(sealContext(v.Target, v.InvestigationID), rec.SealedContent, maxContent)
	if err != nil {
		return contract.Investigation{}, false, fmt.Errorf("investigation %s content failed authentication: %w", id, err)
	}
	var c content
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return contract.Investigation{}, false, fmt.Errorf("investigation %s content: %w", id, err)
	}
	v.Note, v.Model, v.AgentName, v.AgentVersion, v.Steps = c.Note, c.Model, c.AgentName, c.AgentVersion, c.Steps
	return v, true, nil
}

// WithoutSteps is v as every read but the audited one returns it.
func WithoutSteps(v contract.Investigation) contract.Investigation {
	v.Steps, v.AccessAudit = nil, ""
	return v
}

// ForIncident returns an incident's records, oldest first, without steps.
func ForIncident(tx *store.Tx, incidentID string) ([]contract.Investigation, error) {
	out := []contract.Investigation{}
	err := tx.ForEach(IndexBucket, incidentID+"\x00", "", func(_ string, raw []byte) error {
		v, found, err := Get(tx, string(raw))
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("incident %s lists a missing investigation %s", incidentID, raw)
		}
		out = append(out, WithoutSteps(v))
		return nil
	})
	return out, err
}

// Count is how many records an incident has.
func Count(tx *store.Tx, incidentID string) (int, error) {
	n := 0
	err := tx.ForEach(IndexBucket, incidentID+"\x00", "", func(string, []byte) error {
		n++
		return nil
	})
	return n, err
}
