package contract

// Route is one public HTTP route of API v1. The server registers handlers
// from this table and the OpenAPI document is generated from it, so the
// published contract and the running routes are the same list.
type Route struct {
	ID          string
	Method      string
	Path        string // with {param} placeholders
	Roles       []string
	Summary     string
	Request     any // nil when the route takes no JSON body
	Response    any // nil for streaming or empty responses
	Status      int
	Query       []QueryParamDoc
	Errors      []ErrorCode
	Unavailable bool   // documented route that fails with capability_unavailable
	RawBody     string // media type of a streamed (non-JSON) body, request or response
	RawResponse bool   // response is a raw byte stream
	// Credential is how the caller authenticates when it is not a bearer
	// token (CredentialServiceAccountToken: the handler verifies a
	// service-account token in the body; Roles is empty).
	Credential string
}

// QueryParamDoc documents a query string parameter.
type QueryParamDoc struct {
	Name        string
	Description string
	Type        string // string | integer
	Required    bool
}

var (
	publicRoles    = []string{RoleReader, RoleDefender}
	defenderRoles  = []string{RoleDefender}
	anyRole        = []string{RoleAdmin, RoleProducer, RoleExecutor, RoleReader, RoleDefender, RoleCustodian, RoleSensor}
	sensorRoles    = []string{RoleSensor}
	custodianRoles = []string{RoleCustodian}
	holdRoles      = []string{RoleCustodian, RoleDefender}
	adminRoles     = []string{RoleAdmin}
	commonErrors   = []ErrorCode{ErrUnauthenticated, ErrForbiddenRole, ErrInternal}
)

// retrievalErrors are the raw-read outcomes of evidence custody (E03).
var retrievalErrors = []ErrorCode{ErrEvidenceExpired, ErrEvidenceMissing, ErrEvidenceIntegrity, ErrKeyUnavailable, ErrArchiveUnavailable}

func errs(codes ...ErrorCode) []ErrorCode {
	return append(append([]ErrorCode{}, commonErrors...), codes...)
}

// Routes is the v1 route table.
var Routes = []Route{
	// Discovery and identity.
	{ID: "getCapabilities", Method: "GET", Path: "/v1/capabilities", Roles: anyRole, Summary: "Discover implemented capabilities, limits and the caller's grants", Response: Capabilities{}, Status: 200, Errors: errs()},
	{ID: "getHealth", Method: "GET", Path: "/v1/health", Roles: anyRole, Summary: "Component health and coverage as observed by the platform", Response: Health{}, Status: 200, Errors: errs()},
	{ID: "getMetrics", Method: "GET", Path: "/v1/metrics", Roles: anyRole, Summary: "The caller's health view as Prometheus text metrics (component labels only, bounded by configuration)", Status: 200, RawResponse: true, RawBody: "text/plain; version=0.0.4", Errors: errs()},
	{ID: "whoami", Method: "GET", Path: "/v1/whoami", Roles: anyRole, Summary: "The authenticated principal and its active grants", Response: Whoami{}, Status: 200, Errors: errs()},

	// Public evidence plane.
	{ID: "queryObservations", Method: "POST", Path: "/v1/observations/query", Roles: publicRoles, Summary: "Bounded projected observation query (independent of incidents)", Request: ObservationQuery{}, Response: ObservationPage{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrNoGrant, ErrTargetOutOfScope, ErrQueryTooLarge)},
	{ID: "getObservation", Method: "GET", Path: "/v1/observations/{evidence_id}", Roles: publicRoles, Summary: "One projected observation", Response: Observation{}, Status: 200, Errors: errs(ErrSensorEvidence, ErrNotFound, ErrInvalidRequest, ErrEvidenceExpired)},
	{ID: "accessRawEvidence", Method: "POST", Path: "/v1/evidence/{evidence_id}/access", Roles: publicRoles, Summary: "Audited full raw evidence envelope from local custody or the exact archived version (requires evidence.raw_read; enhanced TLS records require include_tls_channel_binding)", Request: RawAccessRequest{}, Response: RawEvidence{}, Status: 200, Errors: errs(append([]ErrorCode{ErrSensorEvidence, ErrRawReadNotGranted, ErrNotFound, ErrCapabilityUnavailable}, retrievalErrors...)...)},
	{ID: "readRawBody", Method: "GET", Path: "/v1/evidence/{evidence_id}/body/{part}", Roles: publicRoles, Summary: "Audited verified body stream from local custody or the exact archived version (requires evidence.raw_read)", Status: 200, RawResponse: true, RawBody: "application/octet-stream", Errors: errs(append([]ErrorCode{ErrSensorEvidence, ErrRawReadNotGranted, ErrNotFound}, retrievalErrors...)...)},
	{ID: "getCustody", Method: "GET", Path: "/v1/evidence/{evidence_id}/custody", Roles: publicRoles, Summary: "A record's four custody facts (capture, local durability, archive assurance, availability) and its custody history; producer and sensor records alike", Response: CustodyStatus{}, Status: 200, Errors: errs(ErrNotFound, ErrInvalidRequest, ErrEvidenceExpired)},
	{ID: "listCustody", Method: "GET", Path: "/v1/custody", Roles: publicRoles, Summary: "Records of a target in an exceptional custody state (overdue or confirmed_lost), to reconcile missed custody.changed events", Response: CustodyPage{}, Status: 200,
		Query:  []QueryParamDoc{{Name: "target", Description: "Target in scope", Type: "string", Required: true}, {Name: "state", Description: "overdue or confirmed_lost", Type: "string", Required: true}, {Name: "after", Description: "Page token from a previous response", Type: "string"}, {Name: "limit", Description: "1-200 (default 50)", Type: "integer"}},
		Errors: errs(ErrInvalidRequest, ErrTargetOutOfScope, ErrQueryTooLarge)},
	{ID: "getTransaction", Method: "GET", Path: "/v1/transactions/{request_id}", Roles: publicRoles, Summary: "Projected manifest of a transaction: state, committed segments and gaps (open transactions included)", Response: TransactionView{}, Status: 200,
		Query: []QueryParamDoc{{Name: "target", Description: "Target in scope", Type: "string", Required: true}}, Errors: errs(ErrNotFound, ErrTargetOutOfScope)},
	{ID: "readTransactionBody", Method: "GET", Path: "/v1/transactions/{request_id}/body/{part}", Roles: publicRoles, Summary: "Audited verified bytes of a transaction part, readable while the transaction is open (requires evidence.raw_read)", Status: 200, RawResponse: true, RawBody: "application/octet-stream",
		Query:  []QueryParamDoc{{Name: "target", Description: "Target in scope", Type: "string", Required: true}, {Name: "offset", Description: "First byte (default 0)", Type: "integer"}, {Name: "length", Description: "Bytes to read (default: to the end of the contiguous committed prefix)", Type: "integer"}},
		Errors: errs(append([]ErrorCode{ErrRawReadNotGranted, ErrNotFound, ErrRangeUnavailable, ErrTargetOutOfScope}, retrievalErrors...)...)},
	{ID: "queryRequestFeatures", Method: "POST", Path: "/v1/request-features/query", Roles: publicRoles, Summary: "Projected request match features with opaque handles", Request: FeatureQuery{}, Response: FeaturePage{}, Status: 200, Errors: errs(ErrSensorEvidence, ErrSchemaViolation, ErrNotFound, ErrQueryTooLarge, ErrTargetOutOfScope, ErrEvidenceExpired)},
	{ID: "readEvents", Method: "GET", Path: "/v1/events", Roles: publicRoles, Summary: "Resumable durable event journal (long-poll with wait)", Response: EventPage{}, Status: 200,
		Query: []QueryParamDoc{
			{Name: "cursor", Description: "Cursor returned by a previous read; empty starts at the beginning of retained history", Type: "string"},
			{Name: "limit", Description: "Maximum events (1-500, default 100)", Type: "integer"},
			{Name: "wait", Description: "Seconds to wait for new events when none are available (0-30)", Type: "integer"},
			{Name: "types", Description: "Comma-separated event types to include", Type: "string"},
			{Name: "target", Description: "Restrict to one target in scope", Type: "string"},
		},
		Errors: errs(ErrCursorInvalid, ErrCursorExpired, ErrQueryTooLarge, ErrNoGrant, ErrTargetOutOfScope)},
	{ID: "listIncidents", Method: "GET", Path: "/v1/incidents", Roles: publicRoles, Summary: "Current incident pointers for a target", Response: IncidentList{}, Status: 200,
		Query:  []QueryParamDoc{{Name: "target", Description: "Target in scope", Type: "string", Required: true}, {Name: "limit", Description: "1-200", Type: "integer"}},
		Errors: errs(ErrTargetOutOfScope, ErrQueryTooLarge)},
	{ID: "getIncident", Method: "GET", Path: "/v1/incidents/{incident_id}", Roles: publicRoles, Summary: "Current revision of an incident", Response: IncidentRevision{}, Status: 200, Errors: errs(ErrNotFound)},
	{ID: "getIncidentRevision", Method: "GET", Path: "/v1/incidents/{incident_id}/revisions/{revision}", Roles: publicRoles, Summary: "Exact immutable incident revision", Response: IncidentRevision{}, Status: 200, Errors: errs(ErrNotFound)},
	{ID: "closeIncident", Method: "POST", Path: "/v1/incidents/{incident_id}/close", Roles: holdRoles, Summary: "Close an incident: end its claims on cited evidence and its source association; later activity opens a new incident", Request: CloseIncidentRequest{}, Response: IncidentLifecycle{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrNotFound, ErrStaleRevision, ErrNoGrant, ErrTargetOutOfScope, ErrCapabilityNotGranted)},
	{ID: "getIncidentLifecycle", Method: "GET", Path: "/v1/incidents/{incident_id}/lifecycle", Roles: []string{RoleReader, RoleDefender, RoleCustodian}, Summary: "Whether an incident is closed and what protects its cited evidence now", Response: IncidentLifecycle{}, Status: 200, Errors: errs(ErrNotFound)},
	{ID: "submitAssessment", Method: "POST", Path: "/v1/assessments", Roles: defenderRoles, Summary: "Submit an attributed assessment citing platform evidence", Request: AssessmentRequest{}, Response: Assessment{}, Status: 201, Errors: errs(ErrSchemaViolation, ErrCapabilityNotGranted, ErrCitationInvalid, ErrStaleRevision, ErrIdempotencyConflict, ErrTargetOutOfScope)},
	{ID: "getAssessment", Method: "GET", Path: "/v1/assessments/{assessment_id}", Roles: publicRoles, Summary: "One recorded assessment", Response: Assessment{}, Status: 200, Errors: errs(ErrNotFound)},
	{ID: "submitInvestigation", Method: "POST", Path: "/v1/investigations", Roles: defenderRoles, Summary: "Record how an agent investigated an incident revision (requires assessment.submit); the record is the agent's own account and authorises nothing", Request: InvestigationRequest{}, Response: Investigation{}, Status: 201, Errors: errs(ErrSchemaViolation, ErrCapabilityNotGranted, ErrCitationInvalid, ErrIdempotencyConflict, ErrConflict, ErrTargetOutOfScope)},
	{ID: "listInvestigations", Method: "GET", Path: "/v1/incidents/{incident_id}/investigations", Roles: publicRoles, Summary: "Investigation records of an incident, oldest first, without their steps", Response: InvestigationList{}, Status: 200, Errors: errs(ErrNotFound)},
	{ID: "getInvestigation", Method: "GET", Path: "/v1/investigations/{investigation_id}", Roles: publicRoles, Summary: "One investigation record without its steps", Response: Investigation{}, Status: 200, Errors: errs(ErrNotFound)},
	{ID: "accessInvestigation", Method: "POST", Path: "/v1/investigations/{investigation_id}/access", Roles: publicRoles, Summary: "Audited read of an investigation record with its steps, which quote evidence (requires evidence.raw_read)", Request: InvestigationAccessRequest{}, Response: Investigation{}, Status: 200, Errors: errs(ErrNotFound, ErrRawReadNotGranted)},
	{ID: "listGrants", Method: "GET", Path: "/v1/grants", Roles: publicRoles, Summary: "The caller's own grants", Response: GrantList{}, Status: 200, Errors: errs()},
	{ID: "claimWork", Method: "POST", Path: "/v1/work/claims", Roles: publicRoles, Summary: "Leased work claims (unavailable in this build)", Status: 501, Unavailable: true, Errors: errs(ErrCapabilityUnavailable)},

	// Retention and holds (E03).
	{ID: "planRetention", Method: "POST", Path: "/v1/retention/plans", Roles: custodianRoles, Summary: "Dry-run plan of a target's retention policy: impact, scope and bucket checks (nothing is deleted)", Request: RetentionPlanRequest{}, Response: RetentionPlan{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrPolicyInvalid, ErrNoGrant, ErrTargetOutOfScope, ErrCapabilityNotGranted)},
	{ID: "getRetentionScope", Method: "GET", Path: "/v1/retention/scope", Roles: custodianRoles, Summary: "This installation's retention scope (installation, catalog and archive bucket/prefix) for a target the custodian administers: what a policy names to delete only its own data", Response: RetentionScope{}, Status: 200,
		Query: []QueryParamDoc{{Name: "target", Description: "Target the caller administers retention for", Type: "string", Required: true}}, Errors: errs(ErrInvalidRequest, ErrNoGrant, ErrTargetOutOfScope, ErrCapabilityNotGranted)},
	{ID: "getRetentionPlan", Method: "GET", Path: "/v1/retention/plans/{plan_id}", Roles: custodianRoles, Summary: "A stored retention plan", Response: RetentionPlan{}, Status: 200, Errors: errs(ErrNotFound)},
	{ID: "applyRetention", Method: "PUT", Path: "/v1/retention/policies/{target}", Roles: custodianRoles, Summary: "Apply a current applicable plan as the target's next retention policy revision", Request: ApplyRetentionRequest{}, Response: RetentionPolicy{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrNotFound, ErrPolicyInvalid, ErrPreviewInvalid, ErrNoGrant, ErrTargetOutOfScope, ErrCapabilityNotGranted)},
	{ID: "getRetentionPolicy", Method: "GET", Path: "/v1/retention/policies/{target}", Roles: custodianRoles, Summary: "The target's retention policy and its deletion intents by state", Response: RetentionPolicy{}, Status: 200, Errors: errs(ErrNotFound, ErrNoGrant, ErrTargetOutOfScope, ErrCapabilityNotGranted)},
	{ID: "placeHold", Method: "POST", Path: "/v1/holds", Roles: holdRoles, Summary: "Protect evidence from retention: each record is held, or too_late with the deletion already started", Request: HoldRequest{}, Response: Hold{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrCitationInvalid, ErrNoGrant, ErrTargetOutOfScope, ErrCapabilityNotGranted)},
	{ID: "getHold", Method: "GET", Path: "/v1/holds/{hold_id}", Roles: holdRoles, Summary: "A hold and its per-record outcome", Response: Hold{}, Status: 200, Errors: errs(ErrNotFound)},
	{ID: "createPreservation", Method: "POST", Path: "/v1/preservation/jobs", Roles: holdRoles, Summary: "Preserve exact evidence (ids, an incident revision or an action's citations) under independent preservation keys", Request: PreservationRequest{}, Response: PreservationJob{}, Status: 200,
		Errors: errs(ErrSchemaViolation, ErrInvalidRequest, ErrCitationInvalid, ErrNotFound, ErrQueryTooLarge, ErrNoGrant, ErrTargetOutOfScope, ErrCapabilityNotGranted, ErrCapabilityUnavailable)},
	{ID: "getPreservation", Method: "GET", Path: "/v1/preservation/jobs/{job_id}", Roles: holdRoles, Summary: "A preservation job and its per-record outcome", Response: PreservationJob{}, Status: 200, Errors: errs(ErrNotFound, ErrCapabilityUnavailable)},
	{ID: "releaseHold", Method: "POST", Path: "/v1/holds/{hold_id}/release", Roles: holdRoles, Summary: "End a hold", Request: ReleaseHoldRequest{}, Response: Hold{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrNotFound)},

	{ID: "queryMetadataHistory", Method: "POST", Path: "/v1/evidence/history/query", Roles: []string{RoleReader, RoleDefender, RoleCustodian}, Summary: "Exact retained deletion and settlement membership for one source identity; paginated and restore-fenced", Request: MetadataHistoryQuery{}, Response: MetadataHistory{}, Status: 200, Errors: errs(ErrInvalidRequest, ErrSchemaViolation, ErrNoGrant, ErrTargetOutOfScope, ErrCapabilityNotGranted, ErrCursorInvalid, ErrCursorExpired)},

	// Actions.
	{ID: "previewAction", Method: "POST", Path: "/v1/actions/preview", Roles: defenderRoles, Summary: "Platform-computed impact preview; no side effects", Request: PreviewRequest{}, Response: ImpactPreview{}, Status: 200, Errors: errs(ErrCapabilityUnavailable, ErrSchemaViolation, ErrCapabilityNotGranted, ErrTargetOutOfScope, ErrPolicyInvalid, ErrPredicateUnsupported, ErrGrantScope, ErrRateExceeded)},
	{ID: "createAction", Method: "POST", Path: "/v1/actions", Roles: defenderRoles, Summary: "Request a typed action under a standing grant", Request: ActionRequest{}, Response: Action{}, Status: 201,
		Errors: errs(ErrCapabilityUnavailable, ErrSchemaViolation, ErrNoGrant, ErrGrantScope, ErrGrantMismatch, ErrGrantRevoked, ErrGrantExpired, ErrCapabilityNotGranted, ErrModeNotGranted, ErrTargetOutOfScope, ErrCitationInvalid, ErrStaleRevision, ErrEvidenceStale, ErrEvidenceDurability, ErrEvidenceNotFinal, ErrEvidenceIncomplete, ErrPolicyInvalid, ErrPredicateUnsupported, ErrDurationExceeded, ErrProtectedTarget, ErrImpactExceeded, ErrImpactInsufficient, ErrPreviewInvalid, ErrConcurrencyExceeded, ErrRateExceeded, ErrOwnershipConflict, ErrIdempotencyConflict, ErrActionsSuspended)},
	{ID: "listActions", Method: "GET", Path: "/v1/actions", Roles: publicRoles, Summary: "Actions on a target in scope", Response: ActionList{}, Status: 200,
		Query:  []QueryParamDoc{{Name: "target", Description: "Target in scope", Type: "string", Required: true}, {Name: "state", Description: "Filter by state", Type: "string"}, {Name: "limit", Description: "1-200", Type: "integer"}},
		Errors: errs(ErrTargetOutOfScope)},
	{ID: "getAction", Method: "GET", Path: "/v1/actions/{action_id}", Roles: publicRoles, Summary: "Action record: request claim, authorization, applied and verified states", Response: Action{}, Status: 200, Errors: errs(ErrNotFound)},
	{ID: "getActionEvents", Method: "GET", Path: "/v1/actions/{action_id}/events", Roles: publicRoles, Summary: "Append-only ledger of an action", Response: ActionEventList{}, Status: 200, Errors: errs(ErrNotFound)},
	{ID: "revokeAction", Method: "POST", Path: "/v1/actions/{action_id}/revoke", Roles: defenderRoles, Summary: "Release an owned control (or another owner's with action.release_others)", Request: RevokeRequest{}, Response: Action{}, Status: 200, Errors: errs(ErrNotFound, ErrOwnershipConflict, ErrActionState, ErrNoGrant)},
	{ID: "verifyAction", Method: "POST", Path: "/v1/actions/{action_id}/verify", Roles: defenderRoles, Summary: "Run a fresh independent verification probe for an applied action", Response: Action{}, Status: 200, Errors: errs(ErrNotFound, ErrActionState)},

	// Custom finding-linked detection rules.
	{ID: "createDetectionRule", Method: "POST", Path: "/v1/detection-rules", Roles: defenderRoles, Summary: "Install a grant-authorized target-scoped custom detection rule", Request: DetectionRuleRequest{}, Response: DetectionRule{}, Status: 201,
		Errors: errs(ErrCapabilityUnavailable, ErrSchemaViolation, ErrNoGrant, ErrGrantScope, ErrGrantMismatch, ErrGrantRevoked, ErrGrantExpired, ErrCapabilityNotGranted, ErrTargetOutOfScope, ErrPolicyInvalid, ErrPredicateUnsupported, ErrIdempotencyConflict)},
	{ID: "listDetectionRules", Method: "GET", Path: "/v1/detection-rules", Roles: publicRoles, Summary: "Custom detection rules on a target in scope", Response: DetectionRuleList{}, Status: 200,
		Query:  []QueryParamDoc{{Name: "target", Description: "Target in scope", Type: "string", Required: true}, {Name: "status", Description: "Filter by status (active or revoked)", Type: "string"}, {Name: "limit", Description: "1-200", Type: "integer"}},
		Errors: errs(ErrTargetOutOfScope, ErrQueryTooLarge)},
	{ID: "revokeDetectionRule", Method: "POST", Path: "/v1/detection-rules/{rule_id}/revoke", Roles: defenderRoles, Summary: "Revoke an owned custom detection rule (or another owner's with action.release_others)", Request: RevokeRequest{}, Response: DetectionRule{}, Status: 200, Errors: errs(ErrNotFound, ErrOwnershipConflict, ErrActionState, ErrNoGrant)},
	{ID: "reportRouteShapes", Method: "POST", Path: "/v1/targets/{target}/route-shapes", Roles: []string{RoleExecutor, RoleProducer}, Summary: "Report bounded sanitized in-memory route metadata shapes observed by a gateway", Request: RouteShapeSnapshot{}, Response: RouteShapeSnapshot{}, Status: 200, Errors: errs(ErrInvalidRequest, ErrSchemaViolation, ErrTargetOutOfScope)},
	{ID: "getRouteShapes", Method: "GET", Path: "/v1/targets/{target}/route-shapes", Roles: publicRoles, Summary: "Latest sanitized in-memory route metadata shapes for a target in scope", Response: RouteShapeSnapshot{}, Status: 200, Errors: errs(ErrInvalidRequest, ErrTargetOutOfScope)},

	// Producer plane.
	{ID: "registerEpoch", Method: "POST", Path: "/v1/producer/epochs", Roles: []string{RoleProducer}, Summary: "Register a new producer epoch", Request: ProducerEpochRequest{}, Response: ProducerEpoch{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrConflict)},
	{ID: "producerState", Method: "GET", Path: "/v1/producer/state", Roles: []string{RoleProducer}, Summary: "Committed sequences per epoch for outbox reconciliation", Response: ProducerState{}, Status: 200, Errors: errs()},
	{ID: "uploadBlob", Method: "PUT", Path: "/v1/producer/blobs/{epoch}/{sequence}/{part}", Roles: []string{RoleProducer}, Summary: "Stream one body blob; verified against Sentry-Content-SHA256 before staging", Response: BlobReceipt{}, Status: 200, RawBody: "application/octet-stream", Errors: errs(ErrInvalidRequest, ErrIdentityConflict, ErrConflict)},
	{ID: "commitRecord", Method: "POST", Path: "/v1/producer/records", Roles: []string{RoleProducer}, Summary: "Atomically commit a sealed record (idempotent per identity)", Request: ProducerRecord{}, Response: RecordReceipt{}, Status: 200, Errors: errs(ErrCapabilityUnavailable, ErrSchemaViolation, ErrIdentityConflict, ErrConflict, ErrTargetOutOfScope, ErrReplayBelowFloor, ErrUnavailable)},
	{ID: "settleEpoch", Method: "POST", Path: "/v1/producer/settlements", Roles: []string{RoleProducer}, Summary: "Settle an epoch's terminal prefix: every sequence up to settled_through committed or declared absent, verified against the platform's commits (E03 #1257)", Request: ProducerSettlement{}, Response: SettlementReceipt{}, Status: 200, Errors: errs(ErrInvalidRequest, ErrSchemaViolation, ErrConflict, ErrIdempotencyConflict)},
	{ID: "commitRecordBatch", Method: "POST", Path: "/v1/producer/record-batches", Roles: []string{RoleProducer}, Summary: "Commit up to 256 records with a durable receipt or a reason per record (E03)", Request: ProducerBatch{}, Response: ProducerBatchReceipt{}, Status: 200, Errors: errs(ErrCapabilityUnavailable, ErrSchemaViolation, ErrUnavailable)},

	// Sensor plane (E05, docs/e05-sensor-contract.md).
	{ID: "registerSensorEpoch", Method: "POST", Path: "/v1/sensor-producer/epochs", Roles: sensorRoles, Summary: "Register a new sensor producer epoch", Request: ProducerEpochRequest{}, Response: ProducerEpoch{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrConflict, ErrSensorScope)},
	{ID: "sensorProducerState", Method: "GET", Path: "/v1/sensor-producer/state", Roles: sensorRoles, Summary: "Committed sensor sequences per epoch for outbox reconciliation", Response: ProducerState{}, Status: 200, Errors: errs()},
	{ID: "settleSensorEpoch", Method: "POST", Path: "/v1/sensor-producer/settlements", Roles: sensorRoles, Summary: "Settle a sensor epoch's terminal prefix (E03 #1257)", Request: ProducerSettlement{}, Response: SettlementReceipt{}, Status: 200, Errors: errs(ErrInvalidRequest, ErrSchemaViolation, ErrConflict, ErrIdempotencyConflict, ErrSensorScope)},
	{ID: "commitSensorBatch", Method: "POST", Path: "/v1/sensor-producer/record-batches", Roles: sensorRoles, Summary: "Commit up to 500 sealed sensor records with a durable receipt or a reason per record", Request: SensorBatch{}, Response: ProducerBatchReceipt{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrSensorScope, ErrUnavailable)},
	{ID: "getOwnSensorSource", Method: "GET", Path: "/v1/sensor-producer/source", Roles: sensorRoles, Summary: "The calling sensor's registered source (target, cluster, node and kinds)", Response: SensorSource{}, Status: 200, Errors: errs(ErrNotFound)},
	{ID: "querySensorObservations", Method: "POST", Path: "/v1/sensor/observations/query", Roles: publicRoles, Summary: "Bounded projected sensor observation query (process, file, flow, log, audit, inventory, gaps, heartbeats)", Request: SensorQuery{}, Response: SensorObservationPage{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrNoGrant, ErrTargetOutOfScope, ErrQueryTooLarge, ErrCursorInvalid)},
	{ID: "getSensorObservation", Method: "GET", Path: "/v1/sensor/observations/{evidence_id}", Roles: publicRoles, Summary: "One projected sensor observation", Response: SensorObservation{}, Status: 200, Errors: errs(ErrNotFound, ErrInvalidRequest, ErrEvidenceExpired)},
	{ID: "accessSensorEvidence", Method: "POST", Path: "/v1/sensor/evidence/{evidence_id}/access", Roles: publicRoles, Summary: "Audited raw sensor record (source bytes included) from local custody or the archived version (requires evidence.raw_read)", Request: RawAccessRequest{}, Response: SensorRawEvidence{}, Status: 200, Errors: errs(append([]ErrorCode{ErrRawReadNotGranted, ErrNotFound}, retrievalErrors...)...)},
	{ID: "getSensorCoverage", Method: "GET", Path: "/v1/sensor/coverage", Roles: publicRoles, Summary: "Per-node, per-plane sensor coverage of a target with recent history", Response: SensorCoverage{}, Status: 200,
		Query: []QueryParamDoc{{Name: "target", Description: "Target in scope", Type: "string", Required: true}}, Errors: errs(ErrInvalidRequest, ErrTargetOutOfScope, ErrNoGrant)},
	{ID: "registerSensorSource", Method: "POST", Path: "/v1/admin/sensor-sources", Roles: adminRoles, Summary: "Register a sensor source: the target, cluster incarnation, node and record kinds a sensor producer may submit", Request: SensorSourceRequest{}, Response: SensorSource{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrConflict, ErrNotFound)},
	{ID: "putSensorEnrollment", Method: "PUT", Path: "/v1/admin/sensor-enrollments/{binding}", Roles: adminRoles, Summary: "Register how one installation's node agents enroll: the cluster, its service-account issuer and public keys, and the agents' service account", Request: SensorEnrollmentRequest{}, Response: SensorEnrollment{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrInvalidRequest)},
	{ID: "listSensorEnrollments", Method: "GET", Path: "/v1/admin/sensor-enrollments", Roles: adminRoles, Summary: "Registered enrollment bindings", Response: SensorEnrollmentList{}, Status: 200, Errors: errs()},
	{ID: "deleteSensorEnrollment", Method: "DELETE", Path: "/v1/admin/sensor-enrollments/{binding}", Roles: adminRoles, Summary: "Remove an enrollment binding: its node agents can no longer enroll (credentials already issued stay until their sources are retired or rotated)", Status: 204, Errors: errs(ErrNotFound)},
	{ID: "enrollSensor", Method: "POST", Path: "/v1/sensor-enrollment", Credential: CredentialServiceAccountToken, Summary: "A node agent exchanges its pod's projected service-account token (audience drost-sentry, bound to the pod and naming its node) for the credentials of its own node's sources; each enrollment rotates them", Request: SensorEnrollRequest{}, Response: SensorEnrollResult{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrUnauthenticated, ErrConflict)},
	{ID: "retireSensorSource", Method: "POST", Path: "/v1/admin/sensor-sources/retire", Roles: adminRoles, Summary: "Retire a sensor source: its records stay, new ones are refused, and coverage no longer lists it", Request: SensorSourceRetireRequest{}, Response: SensorSource{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrNotFound)},
	{ID: "listSensorSources", Method: "GET", Path: "/v1/admin/sensor-sources", Roles: adminRoles, Summary: "Registered sensor sources of a target", Response: SensorSourceList{}, Status: 200,
		Query: []QueryParamDoc{{Name: "target", Description: "Target", Type: "string", Required: true}}, Errors: errs(ErrInvalidRequest)},

	// Executor plane.
	{ID: "getPolicySet", Method: "GET", Path: "/v1/executor/policy-set", Roles: []string{RoleExecutor}, Summary: "Desired policy set for the executor's target (long-poll)", Response: PolicySet{}, Status: 200,
		Query:  []QueryParamDoc{{Name: "after", Description: "Return when the set revision exceeds this value", Type: "integer"}, {Name: "incarnation", Description: "restore_incarnation of the installed set (E03); another value returns at once", Type: "string"}, {Name: "wait", Description: "Seconds to wait (0-30)", Type: "integer"}},
		Errors: errs()},
	{ID: "ackPolicySet", Method: "POST", Path: "/v1/executor/acks", Roles: []string{RoleExecutor}, Summary: "Report the installed policy set and per-policy results", Request: ExecutorAck{}, Status: 204, Errors: errs(ErrCapabilityUnavailable, ErrSchemaViolation, ErrConflict, ErrStaleRevision)},

	// Admin plane.
	{ID: "createPrincipal", Method: "POST", Path: "/v1/admin/principals", Roles: adminRoles, Summary: "Create a machine principal and issue its token once", Request: CreatePrincipalRequest{}, Response: IssuedCredential{}, Status: 201, Errors: errs(ErrSchemaViolation, ErrConflict)},
	{ID: "listPrincipals", Method: "GET", Path: "/v1/admin/principals", Roles: adminRoles, Summary: "List principals (no token material)", Response: PrincipalList{}, Status: 200, Errors: errs()},
	{ID: "rotatePrincipal", Method: "POST", Path: "/v1/admin/principals/{principal_id}/rotate", Roles: adminRoles, Summary: "Issue a new token and invalidate the previous one", Response: IssuedCredential{}, Status: 200, Errors: errs(ErrNotFound, ErrConflict)},
	{ID: "revokePrincipal", Method: "POST", Path: "/v1/admin/principals/{principal_id}/revoke", Roles: adminRoles, Summary: "Revoke a principal", Request: RevokeRequest{}, Response: Principal{}, Status: 200, Errors: errs(ErrNotFound, ErrConflict)},
	{ID: "createGrant", Method: "POST", Path: "/v1/admin/grants", Roles: adminRoles, Summary: "Create a standing delegated grant", Request: GrantSpec{}, Response: Grant{}, Status: 201, Errors: errs(ErrCapabilityUnavailable, ErrSchemaViolation, ErrNotFound)},
	{ID: "listAdminGrants", Method: "GET", Path: "/v1/admin/grants", Roles: adminRoles, Summary: "List all grant revisions", Response: GrantList{}, Status: 200, Errors: errs()},
	{ID: "reviseGrant", Method: "POST", Path: "/v1/admin/grants/{grant_id}/revisions", Roles: adminRoles, Summary: "Replace a grant with a new revision", Request: GrantSpec{}, Response: Grant{}, Status: 201, Errors: errs(ErrCapabilityUnavailable, ErrSchemaViolation, ErrNotFound, ErrConflict)},
	{ID: "revokeGrant", Method: "POST", Path: "/v1/admin/grants/{grant_id}/revoke", Roles: adminRoles, Summary: "Revoke a grant; active controls under it are released", Request: RevokeRequest{}, Response: Grant{}, Status: 200, Errors: errs(ErrNotFound, ErrConflict)},
	{ID: "putTargetConfig", Method: "PUT", Path: "/v1/admin/targets/{target}", Roles: adminRoles, Summary: "Set routes, protected targets, limits and labeled samples", Request: TargetConfig{}, Response: TargetConfig{}, Status: 200, Errors: errs(ErrCapabilityUnavailable, ErrSchemaViolation, ErrConflict)},
	{ID: "getTargetConfig", Method: "GET", Path: "/v1/admin/targets/{target}", Roles: adminRoles, Summary: "Current target configuration", Response: TargetConfig{}, Status: 200, Errors: errs(ErrNotFound)},
	{ID: "createRestoration", Method: "POST", Path: "/v1/admin/targets/{target}/emergency-restorations", Roles: adminRoles, Summary: "Authorize a pre-staged traffic path around failed gateways; records the coverage loss and returns its activation (idempotent by idempotency_key)", Request: EmergencyRestorationRequest{}, Response: EmergencyRestoration{}, Status: 201, Errors: errs(ErrCapabilityUnavailable, ErrSchemaViolation, ErrInvalidRequest, ErrConflict, ErrIdempotencyConflict)},
	{ID: "listRestorations", Method: "GET", Path: "/v1/admin/targets/{target}/emergency-restorations", Roles: adminRoles, Summary: "A target's emergency restorations, newest first", Response: EmergencyRestorationList{}, Status: 200, Errors: errs()},
	{ID: "endRestoration", Method: "POST", Path: "/v1/admin/targets/{target}/emergency-restorations/{restoration_id}/end", Roles: adminRoles, Summary: "End an emergency restoration: returns the retirement for the path executor (the same retirement if it already ended); coverage is closure_pending until the path confirms closure", Request: EndRestorationRequest{}, Response: EmergencyRestoration{}, Status: 200, Errors: errs(ErrCapabilityUnavailable, ErrSchemaViolation, ErrInvalidRequest, ErrNotFound, ErrConflict)},
	{ID: "reissueRestorationToken", Method: "POST", Path: "/v1/admin/targets/{target}/emergency-restorations/{restoration_id}/reissue", Roles: adminRoles, Summary: "Return a restoration's current token again (activation while active, retirement once ended), audited; for an operator whose earlier response or token file was lost", Request: ReissueRestorationRequest{}, Response: EmergencyRestoration{}, Status: 200, Errors: errs(ErrCapabilityUnavailable, ErrSchemaViolation, ErrInvalidRequest, ErrNotFound, ErrConflict)},
	{ID: "confirmRestorationClosure", Method: "POST", Path: "/v1/admin/targets/{target}/emergency-restorations/{restoration_id}/closure", Roles: adminRoles, Summary: "Record the path executor's closure receipt for a restoration; only a verified receipt restores coverage", Request: ConfirmClosureRequest{}, Response: EmergencyRestoration{}, Status: 200, Errors: errs(ErrCapabilityUnavailable, ErrSchemaViolation, ErrInvalidRequest, ErrNotFound, ErrConflict)},
	{ID: "importFrontDoorAudit", Method: "POST", Path: "/v1/admin/targets/{target}/frontdoor-audit", Roles: adminRoles, Summary: "Reconcile the independent front door's signed audit log (E04): entries are verified against the receipt key in the platform configuration, operator restorations are recorded as lost coverage and restored only by a verified closure receipt; repeated lines are skipped", Request: FrontDoorAuditImport{}, Response: FrontDoorReconciliation{}, Status: 200, Errors: errs(ErrCapabilityUnavailable, ErrSchemaViolation, ErrInvalidRequest, ErrConflict)},
	{ID: "getFrontDoorReconciliation", Method: "GET", Path: "/v1/admin/targets/{target}/frontdoor-audit", Roles: adminRoles, Summary: "Where the platform's reconciliation of a front door audit log stands (the most recently imported log, or log_id), with the target's operator restorations not yet restored", Response: FrontDoorReconciliation{}, Status: 200,
		Query: []QueryParamDoc{{Name: "log_id", Description: "SHA-256 of the log's first line", Type: "string"}}, Errors: errs(ErrCapabilityUnavailable, ErrInvalidRequest)},
	{ID: "listOperatorRestorations", Method: "GET", Path: "/v1/admin/targets/{target}/operator-restorations", Roles: adminRoles, Summary: "A target's operator restorations learned from the front door audit log, newest first", Response: OperatorRestorationList{}, Status: 200, Errors: errs()},
	{ID: "getGatewayMembership", Method: "GET", Path: "/v1/admin/targets/{target}/gateways", Roles: adminRoles, Summary: "The executors a target's rollout must reach, with their generation", Response: GatewayMembership{}, Status: 200, Errors: errs(ErrCapabilityUnavailable, ErrNotFound)},
	{ID: "putGatewayMembership", Method: "PUT", Path: "/v1/admin/targets/{target}/gateways", Roles: adminRoles, Summary: "Replace a target's gateway membership (names the current generation)", Request: GatewayMembership{}, Response: GatewayMembership{}, Status: 200, Errors: errs(ErrCapabilityUnavailable, ErrSchemaViolation, ErrInvalidRequest, ErrNotFound, ErrStaleRevision)},
	{ID: "readAudit", Method: "GET", Path: "/v1/admin/audit", Roles: adminRoles, Summary: "Audited privileged operations and denials", Response: AuditPage{}, Status: 200,
		Query: []QueryParamDoc{{Name: "after", Description: "Sequence to continue after", Type: "integer"}, {Name: "limit", Description: "1-500", Type: "integer"}}, Errors: errs()},
	{ID: "createBackup", Method: "POST", Path: "/v1/admin/backups", Roles: adminRoles, Summary: "Online backup: a consistent catalog snapshot, the blob files it references and a manifest naming archive and key responsibilities (written under the platform state directory)", Request: BackupRequest{}, Response: BackupManifest{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrUnavailable)},
	{ID: "stopNewActions", Method: "POST", Path: "/v1/admin/recovery/stop-new-actions", Roles: adminRoles, Summary: "Stop authorizing new actions on a target", Request: RecoveryRequest{}, Response: RecoveryResult{}, Status: 200, Errors: errs(ErrSchemaViolation)},
	{ID: "resumeActions", Method: "POST", Path: "/v1/admin/recovery/resume-actions", Roles: adminRoles, Summary: "Resume authorizing new actions on a target", Request: RecoveryRequest{}, Response: RecoveryResult{}, Status: 200, Errors: errs(ErrSchemaViolation)},
	{ID: "revokeControls", Method: "POST", Path: "/v1/admin/recovery/revoke-controls", Roles: adminRoles, Summary: "Revoke every active Sentry-owned control on a target", Request: RecoveryRequest{}, Response: RecoveryResult{}, Status: 200, Errors: errs(ErrSchemaViolation)},
	{ID: "restorePolicySet", Method: "POST", Path: "/v1/admin/recovery/restore-policy-set", Roles: adminRoles, Summary: "Restore the policies active at a prior set revision (never past their original expiry)", Request: RecoveryRequest{}, Response: RecoveryResult{}, Status: 200, Errors: errs(ErrSchemaViolation, ErrNotFound)},
}

// DocumentedErrors returns every error code a route may return: its explicit
// list, the common authentication/role/internal codes, request-decoding codes
// for routes with a JSON body, and identifier codes for routes with path
// parameters. The OpenAPI document and the live contract tests both use it.
func DocumentedErrors(r Route) []ErrorCode {
	seen := map[ErrorCode]bool{}
	var out []ErrorCode
	add := func(codes ...ErrorCode) {
		for _, c := range codes {
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	add(r.Errors...)
	add(commonErrors...)
	if r.Request != nil {
		add(ErrInvalidRequest, ErrSchemaViolation, ErrPayloadTooLarge, ErrUnsupportedMediaType)
	}
	if len(PathParams(r.Path)) > 0 {
		add(ErrInvalidRequest, ErrNotFound)
	}
	if len(r.Query) > 0 {
		add(ErrInvalidRequest)
	}
	return out
}

// RouteByID returns the route with id.
func RouteByID(id string) (Route, bool) {
	for _, r := range Routes {
		if r.ID == id {
			return r, true
		}
	}
	return Route{}, false
}
