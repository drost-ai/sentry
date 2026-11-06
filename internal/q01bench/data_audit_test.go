package q01bench

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

// TestStorageFieldAudit measures the actual Q01 generator's JSON without
// opening a platform, database or network connection. Output contains sizes and
// distinct-value counts only. It is a fixture composition measurement, never a
// production distribution, physical footprint or capacity result.
func TestStorageFieldAudit(t *testing.T) {
	path := os.Getenv("SENTRY_STORAGE_AUDIT_OUT")
	if path == "" {
		t.Skip("set SENTRY_STORAGE_AUDIT_OUT for the explicit measurement")
	}
	g := &gen{cfg: genConfig{Installation: "audit-fixture", Target: "target"}}
	at := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	records := g.batch(0, 1000, at, false, false)
	type values struct {
		Bytes    int `json:"bytes"`
		Present  int `json:"present"`
		Distinct int `json:"distinct"`
	}
	type measure struct {
		Records        int                `json:"records"`
		RawBytes       int                `json:"raw_bytes"`
		ProjectedBytes int                `json:"projected_bytes"`
		Raw            map[string]*values `json:"raw_fields"`
		Projected      map[string]*values `json:"projected_fields"`
	}
	all := map[string]*measure{}
	distinct := map[string]map[string]bool{}
	add := func(kind, view string, raw []byte, fields map[string]*values) {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatal(err)
		}
		for name, v := range obj {
			m := fields[name]
			if m == nil {
				m = &values{}
				fields[name] = m
			}
			m.Bytes += len(v)
			m.Present++
			key := kind + "/" + view + "/" + name
			if distinct[key] == nil {
				distinct[key] = map[string]bool{}
			}
			distinct[key][string(v)] = true
			m.Distinct = len(distinct[key])
		}
	}
	key, err := seal.NewKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range records {
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		m := all[r.Kind]
		if m == nil {
			m = &measure{Raw: map[string]*values{}, Projected: map[string]*values{}}
			all[r.Kind] = m
		}
		m.Records++
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		m.RawBytes += len(raw)
		add(r.Kind, "raw", raw, m.Raw)
		o := contract.ProjectSensor(&r, r.Identity.EvidenceID())
		if r.Exec != nil && len(r.Exec.Argv) > 0 {
			o.Process.ArgvFingerprint = contract.ArgvFingerprint(key.Subkey(seal.PurposeFingerprint), r.Identity.Target, r.Exec.Argv)
		}
		o.JournalSeq = uint64(i + 1)
		o.Durability = contract.Durability{State: contract.DurabilityLocalDurable, Archive: contract.ArchivePending, LocalDurable: &at, ProducerSealed: r.Times.SealedAt}
		projected, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		m.ProjectedBytes += len(projected)
		add(r.Kind, "projected", projected, m.Projected)
	}
	result := map[string]any{"format": "drost.sentry.q01-field-size-audit.v1", "records": len(records), "scope": "Q01 synthetic generator, one producer/instant; values omitted; no physical or capacity claim", "by_kind": all}
	raw, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}
