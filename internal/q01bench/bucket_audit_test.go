package q01bench

import (
	"fmt"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"testing"
	"time"
)

// This allowlist is declared storage structure, never derived from record data.
// It covers the sealed baseline's 46 populated namespaces plus HTTP/temporary
// namespaces absent from its post-drain snapshot. Any omission is counted and
// makes the scope incomplete; unknown labels are not emitted.
var auditNamespaces = []string{
	"group_custody_members", "group_custody_seals", "group_custody_coverage", "native_custody_seal_queue", "native_custody_ready_queue", "native_custody_overdue_queue", "native_custody_import_pending",
	"cursors", "group_key_filter",
	// Explicit compiled namespaces read by authority, operator and lifecycle checks.
	"action_active", "action_by_target", "action_events", "action_idempotency", "action_rate", "action_removals", "actions", "assessment_idempotency", "assessments", "body_preview_rate", "deletion_catalog_pairs", "detector_source_state", "detector_transaction_rules", "emergency_restoration_keys", "emergency_restorations", "executor_instances", "executor_retired_instances", "frontdoor_audit_heads", "gateway_membership", "impact_previews", "operator_restorations", "policies", "policy_revisions", "policy_set_history", "policy_sets", "preservation_job_keys", "preservation_job_segment", "preservation_jobs", "preserved_records", "preserved_segments", "release_watch", "sensor_enrolled_pods", "sensor_enrollments", "sensor_superseded_pods", "target_action_flags", "target_configs", "record_lifecycle_cohorts", "retention_lifecycle_cohort_index",
	"match_handle_owners", "match_handle_lifecycle",
	"group_settlement_wait", "group_settlement_wake",
	"evidence_groups", "evidence_group_open", "evidence_group_sealing", "evidence_group_due", "evidence_group_config", "evidence_group_exceptions", "evidence_group_protected_ids", "evidence_group_protected_usage", "evidence_group_archive_segments", "journal_groups", "journal_group_sealing",
	"action_migrations", "archive_meta", "archive_legacy_refs", "resource_history_due", "resource_history_state", "archive_segments", "audit", "checkpoints", "custody",
	"archive_active", "custody_pending", "custody_exceptions",
	"deletion_counts", "deletion_intent_of", "deletion_intents", "deletion_receipt_expiry", "deletion_receipt_ranges", "deletion_receipts",
	"executor_status", "grant_head", "grants", "grants_by_principal", "incident_by_evidence", "incident_by_source", "incident_by_target", "incident_head", "incident_revisions",
	"journal", "journal_by_recorded_time", "match_handles", "meta", "metadata_lifecycle", "metadata_outcome_references", "principal_tokens", "principals", "producer_epochs",
	"shared_catalog_files", "record_envelopes", "records", "retention_cursors", "retention_deferred", "retention_frontier", "retention_plans", "retention_policies", "retention_policy_revisions",
	"sensor_by_time", "sensor_coverage", "sensor_index", "sensor_observations", "sensor_sources", "work_due", "work_items", "work_leases",
	"observations", "obs_by_time", "request_features", "transactions", "staged_blobs", "blobs", "blob_bodies", "deletion_active", "metadata_tombstone_due", "metadata_evidence_references",
	"held", "holds", "hold_keys", "preservation_claims", "preserved_marks",
	"journal_value_bytes", "metadata_receipt_generation", "store_opens", "settlement_keys", "settled_absent",
	// HTTP evidence groups (docs/e11-http-evidence-groups.md).
	"blob_digests", "match_handles_grouped", "http_tombstones", "evidence_group_provenance",
	// Incident protection horizon (docs/incident-protection-lifecycle.md).
	"incident_protection_due", "incident_protection_state",
}

func (b *bench) startBucketAudit() func() {
	if !b.cfg.BucketAudit {
		return func() {}
	}
	// Starts before the initial snapshot and stops after the final one. The
	// margin is checked against actual T0/T1; it is not assumed sufficient.
	stop, err := writerdiag.StartQualificationBucketAudit(auditNamespaces, b.cfg.Phases.Measure+2*time.Minute)
	if err != nil {
		b.t.Fatal(err)
	}
	return stop
}

func auditMeasurementCoverage(s *writerdiag.BucketSnapshot, start, end time.Time) error {
	if s == nil {
		return fmt.Errorf("missing measurement audit")
	}
	if !end.After(start) || s.Since.After(start) {
		return fmt.Errorf("audit does not cover measurement start")
	}
	if s.StoppedAt == nil || s.Active {
		return fmt.Errorf("measurement audit is not stopped")
	}
	coveredUntil := s.NotAfter
	if s.StoppedAt.Before(coveredUntil) {
		coveredUntil = *s.StoppedAt
	}
	if coveredUntil.Before(end) {
		return fmt.Errorf("audit ends before measurement: covers %s of %s", coveredUntil.Sub(start), end.Sub(start))
	}
	return nil
}

func TestAuditMeasurementCoverageRejectsOldTenMinuteWindow(t *testing.T) {
	start := time.Now()
	end := start.Add(30 * time.Minute)
	stopped := end.Add(time.Millisecond)
	s := &writerdiag.BucketSnapshot{Since: start.Add(-time.Second), NotAfter: start.Add(10 * time.Minute), StoppedAt: &stopped}
	if err := auditMeasurementCoverage(s, start, end); err == nil {
		t.Fatal("partial ten-minute audit claimed a thirty-minute window")
	}
	s.NotAfter = end.Add(time.Minute)
	if err := auditMeasurementCoverage(s, start, end); err != nil {
		t.Fatal(err)
	}
	s.Since = start.Add(time.Millisecond)
	if err := auditMeasurementCoverage(s, start, end); err == nil {
		t.Fatal("late replacement audit claimed complete coverage")
	}
}

func TestBucketAuditConfigurationIsExplicitAndBounded(t *testing.T) {
	t.Setenv("SENTRY_Q01_BUCKET_AUDIT", "0")
	c, err := loadConfig()
	if err != nil || c.BucketAudit {
		t.Fatal(c, err)
	}
	t.Setenv("SENTRY_Q01_BUCKET_AUDIT", "1")
	t.Setenv("SENTRY_Q01_DIAG", "1")
	c, err = loadConfig()
	if err != nil || !c.BucketAudit {
		t.Fatal(c, err)
	}
	stop, err := writerdiag.StartQualificationBucketAudit(auditNamespaces, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	t.Setenv("SENTRY_Q01_DIAG", "0")
	if _, err := loadConfig(); err == nil {
		t.Fatal("audit silently enabled without diagnostics")
	}
	t.Setenv("SENTRY_Q01_BUCKET_AUDIT", "bad")
	if _, err := loadConfig(); err == nil {
		t.Fatal("invalid audit flag ignored")
	}
}

// auditCoverage checks namespace coverage for the collected observation window,
// not capacity or coverage of an entire measurement longer than the 10min cap.
func auditCoverage(s *writerdiag.BucketSnapshot) error {
	if s == nil {
		return fmt.Errorf("missing bucket audit snapshot")
	}
	if s.Active {
		return fmt.Errorf("bucket audit window is still active")
	}
	if s.UnlistedReads > 0 {
		return fmt.Errorf("%d backend read attempts used unlisted namespaces or operation types", s.UnlistedReads)
	}
	if s.UnlistedMutations != 0 {
		return fmt.Errorf("bucket audit omitted %d unlisted mutations", s.UnlistedMutations)
	}
	if s.Transactions == 0 || len(s.Writes) == 0 {
		return fmt.Errorf("bucket audit has no successful commit observations")
	}
	return nil
}

func TestBucketAuditDoesNotAcceptTheIncompleteFirstSmoke(t *testing.T) {
	// The first real public-loop smoke accounted for capture but omitted 895
	// counter-only mutations. Successful capture must not certify its cost audit.
	first := &writerdiag.BucketSnapshot{Transactions: 785, UnlistedMutations: 895, Writes: []writerdiag.BucketWrite{{Bucket: "records", Puts: 1}}}
	if err := auditCoverage(first); err == nil {
		t.Fatal("incomplete namespace audit was accepted")
	}
	first.UnlistedMutations = 0
	if err := auditCoverage(first); err != nil {
		t.Fatal(err)
	}
	if err := auditCoverage(nil); err == nil {
		t.Fatal("missing audit accepted")
	}
}

func TestAuditNamespaceCoverageRequiresReadsAsWellAsMutations(t *testing.T) {
	s := &writerdiag.BucketSnapshot{Transactions: 1, Writes: []writerdiag.BucketWrite{{Class: writerdiag.ClassAPI, Bucket: "records", Puts: 1}}}
	if err := auditCoverage(s); err != nil {
		t.Fatal("valid control rejected", err)
	}
	s.UnlistedReads = 1
	if err := auditCoverage(s); err == nil {
		t.Fatal("unattributed reads claimed complete namespace scope")
	}
}

func TestBucketAuditIncludesSealedCustodyProtocol(t *testing.T) {
	names := map[string]bool{}
	for _, name := range auditNamespaces {
		names[name] = true
	}
	for _, name := range []string{"group_custody_members", "group_custody_seals", "group_custody_coverage", "native_custody_seal_queue", "native_custody_ready_queue", "native_custody_overdue_queue", "native_custody_import_pending"} {
		if !names[name] {
			t.Fatal("unmeasured sealed namespace", name)
		}
	}
}
