# Namespace register

Baseline `811a6c8a5264ac684568651d4b294cccf6611592`. This maps every enumerated first-party namespace candidate to a functional family; it does not declare every field necessary. See [audit.json](audit.json) for source sites, lifetimes, dynamic-call classification and file classes.

| Family | Persisted state | Critical consumer | Disposition |
| --- | --- | --- | --- |
| catalog_identity | `meta` | Store.Open/initMeta, restore/ownership fencing, compatibility and health. | keep_current_protocol |
| record_identity | `records`, `metadata_evidence_references` | Idempotent delivery, raw/derived reads, detection, replay fencing, preservation, restore validation. | keep_then_retire_with_proof |
| encrypted_payloads | `record_envelopes`, `blob_bodies`, `blobs`, `staged_blobs`, `shared_catalog_files` | Detector HTTP input, raw/transaction API, archive/preservation, body matching, integrity verification. | keep_payload_information_optimize_representation |
| http_views | `observations`, `obs_by_time` | Public queries, current action impact baseline, retention traversal, preservation. | keep_query_semantics_reduce_duplicate_fields |
| transactions | `transactions` | Stream assembly, exact final manifest checks, raw body ranges, live evidence citations and queries. | retire_closed_scratch_keep_manifest |
| sensor_views | `sensor_observations`, `sensor_by_time`, `sensor_index` | EvaluateSensor, sensor API queries/raw access scoping, attribution investigations, retention. | keep_queries_share_immutable_context |
| request_features | `request_features` | Independent agent/matching API and policy construction; detector reads a subset. | recompute_or_materialize_by_lifetime_not_drop_api |
| match_handles | `match_handles` | Policy compilation, renewal and original action requests; safe matching without exposing raw literals. | bound_reference_aware_history |
| producer_history | `producer_epochs`, `settled_absent`, `settlement_keys` | Duplicate/replay refusal, restore incarnation, producer recovery and receipt negotiation. | keep_minimum_replay_state_bound_history |
| source_coverage | `sensor_sources`, `sensor_coverage` | Source validation, source retirement, API coverage, incident uncertainty and health. | keep_truthful_coverage_bound_source_lifetime |
| sensor_enrollment | `sensor_enrollments`, `sensor_enrolled_pods`, `sensor_superseded_pods` | Token issuance, stale pod refusal, node replacement and restore behavior. | keep_authority_fences_design_bounded_issuance |
| journal | `journal`, `journal_by_recorded_time`, `checkpoints` | Detector replay/checkpoint, agent public events, gap accounting after row expiry, durable workflow delivery. | keep_ordering_and_event_facts_reduce_encoding_not_silent_gaps |
| audit | `audit` | Operator audit API, access receipts, recovery and front-door import accountability. | define_export_and_lookup_horizon |
| incidents | `incident_head`, `incident_revisions`, `incident_by_source`, `incident_by_target`, `incident_by_evidence` | Incident/agent queries, action/assessment exact revision citations, preservation selection and custody updates. | keep_live_cases_bound_historical_cases |
| detector_working_state | `detector_source_state`, `detector_transaction_rules` | Stateful scanner detection and no duplicate open/final rule findings. | retire_by_event_watermark_and_closed_transaction |
| archive_resources | `archive_segments`, `archive_active`, `archive_meta` | Upload recovery, proof, cold reads, exact deletion, overview and cost trace. | retire_completed_scratch_and_proven_resource_history |
| custody | `custody`, `custody_pending`, `custody_exceptions` | Cold reads, action minimum durability, incidents, coverage, eviction, retention. | keep_authoritative_state_avoid_duplicate_dispatch |
| preservation | `preservation_jobs`, `preservation_job_keys`, `preservation_job_segment`, `preserved_records`, `preserved_segments` | Preservation API, loss-independent reads, retry/recovery and source protection. | keep_protected_data_with_explicit_budget_and_release |
| retention_policy | `retention_policies`, `retention_policy_revisions`, `retention_plans`, `retention_cursors`, `retention_frontier`, `retention_deferred` | Plan/apply/dispatch validation, changed policy and late delivery behavior, status. | keep_current_policy_bound_expired_plans_and_history |
| deletion_work | `deletion_intents`, `deletion_intent_of`, `deletion_active`, `deletion_counts` | Dispatch/retry/exact physical effect, hold-too-late and outcome API. | keep_active_then_compact_completed |
| deletion_pairs | `deletion_catalog_pairs`, `deletion_catalog_pair_due` | Compatibility reads and experimental paired writer/metadata cleanup. | representation_alternative_not_extra_required_information |
| deletion_receipts | `deletion_receipts`, `deletion_receipt_ranges`, `deletion_receipt_expiry`, `metadata_lifecycle`, `metadata_outcome_references`, `metadata_tombstone_due` | Metadata history API, replay-safe terminal retirement, bounded maintenance/recovery. | keep_minimum_proof_reduce_per_record_bookkeeping |
| cohort_codec | `record_lifecycle_cohorts`, `retention_lifecycle_cohort_due`, `retention_lifecycle_cohort_index` | Mixed-format record/outcome reads and experimental compaction. | representation_alternative_default_writes_not_enabled |
| holds_claims | `holds`, `held`, `hold_keys`, `preservation_claims`, `preserved_marks` | Expiry blocker and preservation atomic selection. | keep_current_protection_bound_released_history |
| durable_work | `work_items`, `work_due`, `work_leases` | All asynchronous/retry/recovery services. | keep_work_needed_for_recovery_remove_duplicate_work |
| principals | `principals`, `principal_tokens` | Authentication, grants, ownership and attribution. | keep_current_identity_bound_history |
| grants | `grants`, `grant_head`, `grants_by_principal` | Authorization, action revalidation and admin listing. | keep_current_permissions_bound_revisions |
| target_config | `target_configs` | Capture interpretation, safe projections, policy compile/impact/revalidation. | keep_current_config_pin_historical_interpretation |
| actions | `actions`, `action_active`, `action_by_target`, `action_events`, `action_idempotency`, `action_migrations`, `action_removals`, `target_action_flags` | Standing actions, release/renew/revalidate, verification, recovery and agent/operator reads. | keep_active_authority_bound_ended_history |
| short_lived_previews | `impact_previews`, `action_rate`, `body_preview_rate` | Fresh action safety previews, request/hour limits and body-content oracle budget. | expire_short_lived_scratch |
| policy_history | `policies`, `policy_revisions`, `policy_sets`, `policy_set_history` | Gateway dispatch, expiry/revocation, effective-scope verification and explicit rollback. | keep_enforced_policy_bound_supported_rollback_history |
| executor_state | `executor_instances`, `executor_retired_instances`, `executor_status`, `gateway_membership`, `release_watch` | Stale receipt refusal, current enforcement verification, membership rollout and independent release verification. | keep_security_fences_use_explicit_credential_retirement |
| assessments | `assessments`, `assessment_idempotency` | Public assessment reads, agent handoff, evidence metadata protection and idempotency. | bound_opinion_history_separately_from_raw_evidence |
| emergency | `emergency_restorations`, `emergency_restoration_keys`, `operator_restorations`, `frontdoor_audit_heads` | Emergency recovery, retirement replay fences, truthful coverage loss/restoration and audit continuation. | keep_current_fences_bound_completed_recovery_history |
| gateway_spool | `meta`, `records`, `live` | Durable capture before platform commit, retry, crash recovery and honest gaps. | keep_unacknowledged_payload_bound_rejected_diagnostics |
| sensor_spool_meta | `meta` | Stable source identity, replay/settlement and recovery. | keep_minimum_producer_state |
| sensor_cursors | `cursors` | Crash-safe source continuation without dropping/repeating source data. | seal_evidence_bearing_cursor_then_bound_lifetime |
| sensor_pending | `pending` | Late metadata association and explicit attribution-expired loss. | keep_bounded_pending_recovery |
| sensor_rejected | `rejected` | Settlement absence and diagnostics/loss reporting. | bound_diagnostics_preserve_settlement_fence |
| sensor_quarantine | `quarantine`, `notices` | Key/binding replacement recovery and truthful known/unknown loss. | keep_bounded_quarantine_and_until_loss_stated |
| adapter_counters | `\0counters` | Journal/audit/order/generation allocation and transactional identity. | keep_ordering_state |
| sensor_record_outbox | `records/<target>` | Delivery/at-least-once retry and scoped settlement. | keep_unacknowledged_normalized_evidence |
