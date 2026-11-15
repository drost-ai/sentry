package refprofile

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/groupconfig"
	"github.com/drost-ai/sentry/internal/metadataconfig"
	"github.com/drost-ai/sentry/internal/pgprofile"
)

func TestReferenceIsValidAndItself(t *testing.T) {
	ref := Reference()
	if d := ref.Differences(); len(d) != 0 {
		t.Fatal(d)
	}
	if err := ref.GroupRetention.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := ref.Metadata.Validate(); err != nil {
		t.Fatal(err)
	}
	if !pgprofile.Known(ref.PostgreSQLProfile) || ref.PostgreSQLProfile == "" {
		t.Fatal("reference PostgreSQL profile is not a declared one")
	}
	// The protection budget fits the horizon at the reference load: about
	// one new citation every three seconds (docs/incident-protection-lifecycle.md).
	if ref.IncidentProtectionSeconds/3 > int64(ref.GroupRetention.MaxProtectedRecords) {
		t.Fatal("protection budget below the horizon's steady-state need")
	}
}

func TestDifferencesNameEveryChangedSetting(t *testing.T) {
	for name, change := range map[string]func(*Settings){
		"custody_runtime":                     func(s *Settings) { s.CustodyRuntime = "" },
		"group_retention":                     func(s *Settings) { s.GroupRetention.Slots = 256 },
		"metadata":                            func(s *Settings) { s.Metadata.Journal.RetainSeconds = 60 },
		"incident_protection_seconds":         func(s *Settings) { s.IncidentProtectionSeconds = 0 },
		"catalog.postgresql.resource_profile": func(s *Settings) { s.PostgreSQLProfile = pgprofile.CapacityV1 },
		"archive.segment_max_age_s":           func(s *Settings) { s.Archive.SegmentMaxAgeSeconds = 0 },
		"archive.overdue_after_s":             func(s *Settings) { s.Archive.OverdueAfterSeconds = 60 },
		"archive.evict_local_after_s":         func(s *Settings) { s.Archive.EvictLocalAfterSeconds = 60 },
	} {
		s := Reference()
		change(&s)
		d := s.Differences()
		if len(d) != 1 || !strings.HasPrefix(d[0], name+" ") {
			t.Fatalf("%s: %v", name, d)
		}
	}
}

// A setting written at the platform's default is the same setting as one
// left out.
func TestDefaultsCompareAsWritten(t *testing.T) {
	s := Reference()
	s.Archive.OverdueAfterSeconds = 0
	s.GroupRetention.CustodyOverdueNanos = int64(s.GroupRetention.CustodyOverdueAfter())
	s.GroupRetention.ArchiveMaxRecords = 256
	if d := s.Differences(); len(d) != 0 {
		t.Fatal(d)
	}
}

// fragment is the part of a deployment profile deploy/reference/<Name>.json
// states, with the deployment profile's field names.
type fragment struct {
	ReferenceProfile          string                `json:"reference_profile"`
	CustodyRuntime            string                `json:"custody_runtime"`
	GroupRetention            groupconfig.Config    `json:"group_retention"`
	Metadata                  metadataconfig.Config `json:"metadata"`
	IncidentProtectionSeconds int64                 `json:"incident_protection_seconds"`
	Catalog                   struct {
		Backend    string `json:"backend"`
		PostgreSQL struct {
			Compose         bool   `json:"compose"`
			ResourceProfile string `json:"resource_profile"`
		} `json:"postgresql"`
	} `json:"catalog"`
	Archive struct {
		SegmentMaxAgeSeconds   int `json:"segment_max_age_s"`
		OverdueAfterSeconds    int `json:"overdue_after_s"`
		EvictLocalAfterSeconds int `json:"evict_local_after_s"`
	} `json:"archive"`
}

// The shipped settings fragment is exactly the reference configuration.
func TestShippedFragmentIsTheReference(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "reference", Name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f fragment
	if err := dec.Decode(&f); err != nil {
		t.Fatal(err)
	}
	if f.ReferenceProfile != Name || f.Catalog.Backend != "postgresql" || !f.Catalog.PostgreSQL.Compose {
		t.Fatalf("fragment names %q, catalog %+v", f.ReferenceProfile, f.Catalog)
	}
	s := Settings{CustodyRuntime: f.CustodyRuntime, GroupRetention: f.GroupRetention, Metadata: f.Metadata, IncidentProtectionSeconds: f.IncidentProtectionSeconds,
		PostgreSQLProfile: f.Catalog.PostgreSQL.ResourceProfile, Archive: Archive{SegmentMaxAgeSeconds: f.Archive.SegmentMaxAgeSeconds, OverdueAfterSeconds: f.Archive.OverdueAfterSeconds, EvictLocalAfterSeconds: f.Archive.EvictLocalAfterSeconds}}
	if d := s.Differences(); len(d) != 0 {
		t.Fatal(d)
	}
}
