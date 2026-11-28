package contract

import (
	"encoding/json"
	"time"
)

// FormatEvent identifies a journal event envelope.
const FormatEvent = "drost.sentry.event.v1"

// Event types on the durable journal. The journal is the live stream: every
// committed record, finding revision, escalation, assessment and action
// transition appends exactly one event in the same transaction as the state
// change it describes.
const (
	EventObservationRecorded = "observation.recorded"
	EventCaptureGap          = "capture.gap"
	EventIncidentRevised     = "incident.revised"
	EventEscalationRaised    = "escalation.raised"
	EventAssessmentRecorded  = "assessment.recorded"
	EventActionTransitioned  = "action.transitioned"
	EventPolicySetChanged    = "policy_set.changed"
	EventGrantChanged        = "grant.changed"
	EventCoverageChanged     = "coverage.changed"
	// EventCustodyChanged (E03) records a change of a record's archive
	// assurance or availability; it is never a new observation.
	EventCustodyChanged = "custody.changed"
	// EventReassessmentRequested (E03) tells the external agent that the
	// platform withdrew one of its active controls because the control's
	// authority or evidence conditions no longer hold.
	EventReassessmentRequested = "action.reassessment_requested"
	// EventPlatformRestored (E03) records that the platform was restored
	// from a backup: events after the restore point were lost.
	EventPlatformRestored = "platform.restored"
	// EventSensorRecorded (E05) records a committed sensor record, and
	// EventSensorCoverage a change of a target's sensor coverage. Both are
	// opt-in: an event read that does not name them in its types filter
	// never returns them, so an E01-E04 client never meets them.
	EventSensorRecorded = "sensor.recorded"
	EventSensorCoverage = "sensor.coverage_changed"
	// EventSensorCustody (E05) is custody.changed for a sensor record.
	EventSensorCustody       = "sensor.custody_changed"
	EventSensorCustodyBatch  = "sensor.custody_batch.v1"
	EventSensorGroupRetired  = "sensor.group.retired.v1"
	FormatSensorCustodyBatch = "drost.sentry.sensor-custody-batch.v1"
	MaxSensorCustodyChanges  = 16
	// EventInvestigationRecorded records that an agent stored the record of
	// an investigation. It is opt-in like the sensor events: only an event
	// read that names it in its types filter returns it.
	EventInvestigationRecorded = "investigation.recorded"
)

// LegacyEventTypes are the E01-E04 types an unfiltered event read returns.
var LegacyEventTypes = []string{
	EventObservationRecorded, EventCaptureGap, EventIncidentRevised, EventEscalationRaised,
	EventAssessmentRecorded, EventActionTransitioned, EventPolicySetChanged, EventGrantChanged,
	EventCoverageChanged, EventCustodyChanged, EventReassessmentRequested, EventPlatformRestored,
}

// EventTypes lists every type in a stable order.
var EventTypes = []string{
	EventObservationRecorded, EventCaptureGap, EventIncidentRevised, EventEscalationRaised,
	EventAssessmentRecorded, EventActionTransitioned, EventPolicySetChanged, EventGrantChanged,
	EventCoverageChanged, EventCustodyChanged, EventReassessmentRequested, EventPlatformRestored,
	EventSensorRecorded, EventSensorCoverage, EventSensorCustody, EventSensorCustodyBatch, EventSensorGroupRetired,
	EventInvestigationRecorded,
}

// Subject identifies what an event is about.
type Subject struct {
	Kind     string `json:"kind" schema:"enum=observation|incident|assessment|action|policy_set|grant|coverage|platform|evidence_group|investigation"`
	ID       string `json:"id" schema:"maxLength=64"`
	Revision int    `json:"revision,omitempty" schema:"min=0"`
}

// Event is one durable journal entry. Delivery is at-least-once: a client
// that re-reads from an older cursor sees the same event_id again and must
// treat it idempotently.
type Event struct {
	Format     string          `json:"format" schema:"enum=drost.sentry.event.v1"`
	EventID    string          `json:"event_id" schema:"pattern=^je_[0-9a-f]{16}$"`
	Sequence   uint64          `json:"sequence" schema:"min=1"`
	Type       string          `json:"type" schema:"enum=observation.recorded|capture.gap|incident.revised|escalation.raised|assessment.recorded|action.transitioned|policy_set.changed|grant.changed|coverage.changed|custody.changed|action.reassessment_requested|platform.restored|sensor.recorded|sensor.coverage_changed|sensor.custody_changed|sensor.custody_batch.v1|sensor.group.retired.v1|investigation.recorded"`
	Target     string          `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	RecordedAt time.Time       `json:"recorded_at"`
	Subject    Subject         `json:"subject"`
	Data       json.RawMessage `json:"data,omitempty"`
}

// EventPage is one bounded read of the journal. next_cursor resumes after
// the last returned event; when no events are returned it equals the request
// cursor (or the head when the request had none and the journal is empty).
type EventPage struct {
	Events       []Event `json:"events" schema:"maxItems=500"`
	NextCursor   string  `json:"next_cursor" schema:"maxLength=64"`
	HeadSequence uint64  `json:"head_sequence"`
	FloorSeq     uint64  `json:"floor_sequence"`
	Waited       bool    `json:"waited"`
}

// SensorEventData is carried by sensor.recorded events.
type SensorEventData struct {
	EvidenceID     string    `json:"evidence_id" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	Kind           string    `json:"kind" schema:"maxLength=32"`
	Plane          string    `json:"plane,omitempty" schema:"maxLength=16"`
	NodeUID        string    `json:"node_uid,omitempty" schema:"maxLength=36"`
	ObservedAt     time.Time `json:"observed_at"`
	LocalDurableAt time.Time `json:"local_durable_at"`
}

// SensorCoverageEventData is carried by sensor.coverage_changed events.
type SensorCoverageEventData struct {
	Producer string    `json:"producer" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	NodeUID  string    `json:"node_uid,omitempty" schema:"maxLength=36"`
	Plane    string    `json:"plane" schema:"enum=process|file|flow|log|audit|inventory"`
	From     string    `json:"from" schema:"maxLength=16"`
	To       string    `json:"to" schema:"maxLength=16"`
	Reason   string    `json:"reason,omitempty" schema:"maxLength=256"`
	At       time.Time `json:"at"`
}

// ObservationEventData is carried by observation.recorded events.
type ObservationEventData struct {
	EvidenceID     string    `json:"evidence_id" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	Kind           string    `json:"kind" schema:"maxLength=32"`
	ObservedAt     time.Time `json:"observed_at"`
	LocalDurableAt time.Time `json:"local_durable_at"`
	Probe          bool      `json:"verification_probe"`
	// RequestID is the opaque gateway request ID of an http_transaction or
	// stream_segment record, and Stage an http_transaction record's stage
	// (open, final, abandoned; final for a record that predates stages): a
	// consumer can follow a request to its evidence, and tell first usable
	// from final evidence, after retention removed the observation itself
	// (KS-19 Q-01). Optional; absent for other kinds and in events
	// recorded before they were added.
	RequestID string `json:"request_id,omitempty" schema:"pattern=^rq_[a-z2-7]{26}$"`
	Stage     string `json:"stage,omitempty" schema:"enum=open|final|abandoned"`
	// Completeness is the record's completeness status: a final record
	// whose capture was incomplete is not full capture (KS-19 QR2-02).
	// Optional; absent in events recorded before it was added.
	Completeness string `json:"completeness,omitempty" schema:"enum=complete|incomplete"`
}

// EscalationEventData is carried by escalation.raised events. Timestamps let
// clients measure observed-to-escalation latency of the local live path.
type EscalationEventData struct {
	IncidentID       string    `json:"incident_id" schema:"pattern=^in_[a-z2-7]{26}$"`
	Revision         int       `json:"revision" schema:"min=1"`
	Reason           string    `json:"reason" schema:"enum=new_incident|severity_increase|new_rule|new_consequence"`
	Severity         string    `json:"severity" schema:"enum=info|low|medium|high|critical"`
	SourceObservedAt time.Time `json:"source_observed_at"`
	LocalDurableAt   time.Time `json:"local_durable_at"`
	EscalatedAt      time.Time `json:"escalated_at"`
	ObservedToEscMS  int64     `json:"observed_to_escalation_ms" schema:"min=0"`
	DurableToEscMS   int64     `json:"durable_to_escalation_ms" schema:"min=0"`
	Archive          string    `json:"archive" schema:"enum=local_only|pending|remote_committed|overdue|confirmed_lost"`
}

// ActionEventData is carried by action.transitioned events.
type ActionEventData struct {
	ActionID string `json:"action_id" schema:"pattern=^ac_[a-z2-7]{26}$"`
	From     string `json:"from" schema:"maxLength=32"`
	To       string `json:"to" schema:"maxLength=32"`
	Owner    string `json:"owner" schema:"pattern=^pr_[a-z2-7]{26}$"`
	Reason   string `json:"reason,omitempty" schema:"maxLength=256"`
}

// Custody transitions (E03, docs/e03-custody-contract.md section 8.4).
const (
	CustodyQueued    = "queued"
	CustodyCommitted = "committed"
	CustodyOverdue   = "overdue"
	CustodyLost      = "lost"
	CustodyRecovered = "recovered"
	CustodyExpired   = "expired"
)

// CustodyRevision is one appended custody fact of a record.
type CustodyRevision struct {
	Revision   int       `json:"revision" schema:"min=1"`
	State      string    `json:"state" schema:"enum=local_only|pending|remote_committed|overdue|confirmed_lost"`
	Transition string    `json:"transition" schema:"enum=queued|committed|overdue|lost|recovered|expired"`
	At         time.Time `json:"at"`
	SegmentID  string    `json:"segment_id,omitempty" schema:"pattern=^sg_[a-z2-7]{26}$"`
	Reason     string    `json:"reason,omitempty" schema:"maxLength=256"`
}

// ReassessmentEventData is carried by action.reassessment_requested.
type ReassessmentEventData struct {
	ActionID    string   `json:"action_id" schema:"pattern=^ac_[a-z2-7]{26}$"`
	Owner       string   `json:"owner" schema:"pattern=^pr_[a-z2-7]{26}$"`
	GrantID     string   `json:"grant_id,omitempty" schema:"pattern=^gr_[a-z2-7]{26}$"`
	Reason      string   `json:"reason" schema:"maxLength=256"`
	EvidenceIDs []string `json:"evidence_ids" schema:"maxItems=64;itemPattern=^ev1_[0-9a-f]{32}$"`
}

// CustodyEventData is carried by custody.changed events.
type CustodyEventData struct {
	EvidenceID string `json:"evidence_id" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	CustodyRevision
}

// SensorCustodyBatchData carries exact identities and revisions. No future
// member lookup or unproven source interval is needed to replay it.
type SensorCustodyBatchData struct {
	Format   string             `json:"format" schema:"enum=drost.sentry.sensor-custody-batch.v1"`
	GroupID  string             `json:"group_id" schema:"pattern=^eg_[0-9a-f]{16}$"`
	BatchKey string             `json:"batch_key" schema:"maxLength=512"`
	Changes  []CustodyEventData `json:"changes" schema:"maxItems=16"`
}
