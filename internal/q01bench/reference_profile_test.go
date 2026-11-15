package q01bench

import (
	"errors"
	"fmt"
	"os"

	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/refprofile"
	"github.com/drost-ai/sentry/internal/store"
)

// runGroupRetention is the run's group retention: the reference
// configuration's (internal/refprofile) with this run's periods, slots and
// archive publication bound, and sealed custody only under that runtime.
// Under SENTRY_Q01_REFERENCE_PROFILE it is the reference's exactly.
func runGroupRetention(cfg config, archiveBound int) *store.GroupRetention {
	g := refprofile.GroupRetention()
	g.ArchiveMaxRecords, g.BucketSeconds, g.RawSeconds, g.DerivedSeconds, g.Slots = archiveBound, cfg.GroupBucketSeconds, cfg.RetentionSeconds, cfg.RetentionSeconds, cfg.GroupSlots
	if cfg.CustodyRuntime != platform.SealedCustodyV1 {
		g.CustodyMode, g.ArchiveClass = "", ""
	}
	return &g
}

// applyReferenceProfile sets the reference configuration's retention
// periods and slots and refuses a run whose other settings differ from it.
func (c *config) applyReferenceProfile(name string) error {
	if name == "" {
		return nil
	}
	if name != refprofile.Name {
		return fmt.Errorf("SENTRY_Q01_REFERENCE_PROFILE must be empty or %s", refprofile.Name)
	}
	ref := refprofile.Reference()
	g := ref.GroupRetention
	if g.DerivedSeconds != g.RawSeconds {
		return errors.New("the harness runs one retention period for raw and derived evidence")
	}
	c.ReferenceProfile = name
	c.RetentionSeconds, c.GroupBucketSeconds, c.GroupSlots = g.RawSeconds, g.BucketSeconds, g.Slots
	var errs []error
	need := func(ok bool, what string) {
		if !ok {
			errs = append(errs, errors.New(what))
		}
	}
	need(c.CustodyRuntime == ref.CustodyRuntime, "SENTRY_Q01_CUSTODY_RUNTIME="+ref.CustodyRuntime)
	need(c.GroupRetention, "SENTRY_Q01_GROUP_RETENTION=1")
	need(c.Metadata, "SENTRY_Q01_METADATA=1")
	need(c.IndexedArchiveWork && c.ArchiveMode != "none", "an archive with SENTRY_Q01_INDEXED_ARCHIVE_WORK=1")
	need(!c.SharedPayloads, "SENTRY_Q01_SHARED_PAYLOADS unset")
	need(int64(c.IncidentProtectionSeconds) == ref.IncidentProtectionSeconds, fmt.Sprintf("SENTRY_Q01_INCIDENT_PROTECTION_SECONDS=%d", ref.IncidentProtectionSeconds))
	need(os.Getenv("SENTRY_PGTEST_RESOURCE_PROFILE") == ref.PostgreSQLProfile, "SENTRY_PGTEST_RESOURCE_PROFILE="+ref.PostgreSQLProfile)
	reference := load{SensorPerSecond: refprofile.SensorRecordsPerSecond, HTTPPerSecond: refprofile.HTTPExchangesPerSecond, HTTPBytes: refprofile.HTTPBodyBytes, HTTPMode: modeExchange}
	// The standalone burst is its own load: no background load beside it.
	burst := os.Getenv("SENTRY_Q01_CASES") == "burst" && c.Load == load{HTTPBytes: refprofile.HTTPBodyBytes, HTTPMode: modeExchange}
	need(c.Load == reference || burst, "the reference load (or, for the standalone burst case, none beside it)")
	if len(errs) > 0 {
		return fmt.Errorf("reference profile %s requires: %w", name, errors.Join(errs...))
	}
	return nil
}

// referenceSwitchesUnset refuses a reference run built with any linker
// switch that changes what runs: the reference is the shipped behaviour.
func referenceSwitchesUnset() error {
	for name, v := range map[string]string{"benchmarkWriterLanes": benchmarkWriterLanes, "benchmarkIngestPriority": benchmarkIngestPriority, "benchmarkArchiveMaxRecords": benchmarkArchiveMaxRecords,
		"benchmarkArchivePlacements": benchmarkArchivePlacements, "benchmarkInlineCommit": benchmarkInlineCommit, "benchmarkGroupKeyRouting": benchmarkGroupKeyRouting,
		"benchmarkJournalRangeRouting": benchmarkJournalRangeRouting, "benchmarkArchiveGroupSummaries": benchmarkArchiveGroupSummaries, "benchmarkScopedNativeReads": benchmarkScopedNativeReads, "benchmarkGroupedHTTP": benchmarkGroupedHTTP} {
		if v != "" {
			return fmt.Errorf("reference profile %s refuses the linker switch %s=%s", refprofile.Name, name, v)
		}
	}
	return nil
}
