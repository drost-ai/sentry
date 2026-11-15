// Package refprofile is the supported reference configuration: the settings
// the capacity qualification runs (internal/q01bench) and a deployment of
// the qualified tier uses (internal/localctl). Both read them from here, so
// what is deployed under this name is what was tested. Changing a value
// here is a new configuration: give it a new Name and qualify it again.
package refprofile

import (
	"fmt"
	"reflect"

	"github.com/drost-ai/sentry/internal/groupconfig"
	"github.com/drost-ai/sentry/internal/metadataconfig"
	"github.com/drost-ai/sentry/internal/pgprofile"
)

// Name names this configuration in deployment profiles, plans and run
// records.
const Name = "capacity-4c8g-r1"

// The tier and the load it is qualified for. A host of this tier runs the
// platform, the gateway and PostgreSQL and nothing else of substance.
const (
	CPUs        = 4
	MemoryBytes = 8 << 30

	SensorRecordsPerSecond = 765
	HTTPExchangesPerSecond = 100
	// HTTPBodyBytes is the size of each request and each response body.
	HTTPBodyBytes = 4096
)

// Settings are the deployment settings the reference configuration fixes.
// Everything else in a deployment (addresses, names, credentials, the
// archive's adapter and keys, the customer application) is the
// installation's own.
type Settings struct {
	CustodyRuntime            string                `json:"custody_runtime"`
	GroupRetention            groupconfig.Config    `json:"group_retention"`
	Metadata                  metadataconfig.Config `json:"metadata"`
	IncidentProtectionSeconds int64                 `json:"incident_protection_seconds"`
	PostgreSQLProfile         string                `json:"postgresql_resource_profile"`
	Archive                   Archive               `json:"archive"`
}

// Archive is the archive packaging the configuration fixes, as the
// deployment profile's archive section states it (0: the platform default).
// Under the sealed runtime a segment also closes at 256 records or 64 MiB
// (the platform's fixed values for that runtime).
type Archive struct {
	// SegmentMaxAgeSeconds closes a segment this long after its first
	// record. The platform default is 30 s; the reference is 1 s.
	SegmentMaxAgeSeconds int `json:"segment_max_age_s"`
	// OverdueAfterSeconds is when unarchived evidence is reported overdue
	// (platform default 600 s); it is also the sealed custody overdue bound.
	OverdueAfterSeconds int `json:"overdue_after_s"`
	// EvictLocalAfterSeconds is when a local copy may be evicted after
	// archival; 0 keeps the platform default.
	EvictLocalAfterSeconds int `json:"evict_local_after_s"`
}

// Platform defaults the comparison resolves a zero setting to.
const (
	defaultSegmentMaxAgeSeconds = 30
	defaultOverdueAfterSeconds  = 600
)

// Reference returns the reference configuration's settings.
func Reference() Settings {
	return Settings{
		CustodyRuntime:            "sealed-v1",
		GroupRetention:            GroupRetention(),
		Metadata:                  Metadata(),
		IncidentProtectionSeconds: 3600,
		PostgreSQLProfile:         pgprofile.CapacityV2,
		Archive:                   Archive{SegmentMaxAgeSeconds: 1, OverdueAfterSeconds: defaultOverdueAfterSeconds},
	}
}

// GroupRetention is the reference group retention: one hour of raw and
// derived evidence in five-minute buckets, sealed custody in the routine
// archive class, and a protection budget of 2,048 records and 128 MiB for
// a one-hour incident protection horizon.
func GroupRetention() groupconfig.Config {
	return groupconfig.Config{
		CustodyMode:         "sealed-v1",
		ArchiveClass:        "routine",
		JournalSeconds:      600,
		HistorySeconds:      180,
		BucketSeconds:       300,
		RawSeconds:          3600,
		DerivedSeconds:      3600,
		Slots:               512,
		MaxRecords:          100000,
		MaxSources:          32,
		MaxProtectedRecords: 2048,
		MaxProtectedBytes:   128 << 20,
	}
}

// Metadata is the reference metadata lifecycle.
func Metadata() metadataconfig.Config {
	var m metadataconfig.Config
	m.Journal = metadataconfig.Journal{RetainSeconds: 600, HardCapBytes: 1 << 30, ControlReserveBytes: 8 << 20, ConsumerLagDegradedSeconds: 2, GapAlertSeconds: 86400}
	m.Outcomes.LookupSeconds = 60
	m.Outcomes.ReceiptRetainSeconds = 180
	m.Tombstones.LookupSeconds = 60
	return m
}

// Differences lists, by setting name, where s differs from the reference.
// Empty means s is the reference configuration. A setting left at zero is
// compared as the default the platform gives it.
func (s Settings) Differences() []string {
	s, ref := s.resolved(), Reference().resolved()
	var out []string
	add := func(name string, got, want any) {
		if !reflect.DeepEqual(got, want) {
			out = append(out, fmt.Sprintf("%s is %v, the reference is %v", name, got, want))
		}
	}
	add("custody_runtime", s.CustodyRuntime, ref.CustodyRuntime)
	add("group_retention", s.GroupRetention, ref.GroupRetention)
	add("metadata", s.Metadata, ref.Metadata)
	add("incident_protection_seconds", s.IncidentProtectionSeconds, ref.IncidentProtectionSeconds)
	add("catalog.postgresql.resource_profile", s.PostgreSQLProfile, ref.PostgreSQLProfile)
	add("archive.segment_max_age_s", s.Archive.SegmentMaxAgeSeconds, ref.Archive.SegmentMaxAgeSeconds)
	add("archive.overdue_after_s", s.Archive.OverdueAfterSeconds, ref.Archive.OverdueAfterSeconds)
	add("archive.evict_local_after_s", s.Archive.EvictLocalAfterSeconds, ref.Archive.EvictLocalAfterSeconds)
	return out
}

// resolved replaces settings left at zero with the platform's default.
func (s Settings) resolved() Settings {
	g := &s.GroupRetention
	if g.CustodyMode != "" {
		g.CustodyOverdueNanos = int64(g.CustodyOverdueAfter())
	}
	g.ArchiveMaxRecords = g.ArchivePublicationBound()
	if s.Archive.SegmentMaxAgeSeconds == 0 {
		s.Archive.SegmentMaxAgeSeconds = defaultSegmentMaxAgeSeconds
	}
	if s.Archive.OverdueAfterSeconds == 0 {
		s.Archive.OverdueAfterSeconds = defaultOverdueAfterSeconds
	}
	return s
}
