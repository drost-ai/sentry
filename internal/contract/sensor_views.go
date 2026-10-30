package contract

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

// ProcessSummary is the projection of a process exec or exit. Arguments
// and the working directory are raw evidence; the projection says how many
// argument bytes the source delivered, in which form, and a digest so two
// records can be compared without disclosing them.
type ProcessSummary struct {
	ExecID        string  `json:"exec_id" schema:"maxLength=128"`
	ParentExecID  string  `json:"parent_exec_id,omitempty" schema:"maxLength=128"`
	PID           uint32  `json:"pid"`
	ParentPID     uint32  `json:"parent_pid,omitempty"`
	Binary        string  `json:"binary,omitempty" schema:"maxLength=4096"`
	BinaryName    string  `json:"binary_name,omitempty" schema:"maxLength=255"`
	Acquisition   string  `json:"acquisition,omitempty" schema:"enum=kernel_event|procfs_scan"`
	UID           *uint32 `json:"uid,omitempty"`
	ArgvForm      string  `json:"argv_form,omitempty" schema:"enum=exact_nul_separated|collector_joined_lossy|unavailable"`
	ArgvBytes     int     `json:"argv_bytes" schema:"min=0"`
	ArgvTruncated bool    `json:"argv_truncated"`
	// ArgvFingerprint is a keyed fingerprint of the exact argv bytes:
	// equal fingerprints mean equal arguments within one target; it is not
	// comparable across targets or installations and cannot be computed
	// (or a guessed argument checked) without the platform's key. The
	// argv itself stays in audited raw custody. Projections of records
	// committed before observation v2 carry none.
	ArgvFingerprint string   `json:"argv_fingerprint,omitempty" schema:"pattern=^af1_[a-z2-7]{26}$"`
	RuntimeHelper   bool     `json:"runtime_helper"`
	Flags           []string `json:"flags,omitempty" schema:"maxItems=16;itemPattern=^[A-Za-z]{1,32}$"`
	// Exit fields (process_exit).
	Status       *int32 `json:"status,omitempty"`
	Signal       string `json:"signal,omitempty" schema:"maxLength=24"`
	OutcomeKnown bool   `json:"outcome_known"`
}

// FileSummary is the projection of a file access: the operation, path and
// result. File contents are never part of a sensor record.
type FileSummary struct {
	ExecID    string `json:"exec_id" schema:"maxLength=128"`
	PID       uint32 `json:"pid"`
	Operation string `json:"operation" schema:"enum=open|permission_check|rename|unlink|truncate|chmod"`
	Access    string `json:"access,omitempty" schema:"enum=read|write|read_write|exec|other"`
	Path      string `json:"path" schema:"maxLength=4096"`
	PathKind  string `json:"path_kind" schema:"enum=process_supplied|kernel_resolved"`
	NewPath   string `json:"new_path,omitempty" schema:"maxLength=4096"`
	Result    string `json:"result" schema:"enum=allowed|refused|error|unknown"`
	Errno     int    `json:"errno,omitempty"`
}

// LogSummary is the projection of a log fragment or logical record: its
// position and size, never its content.
type LogSummary struct {
	Stream     string     `json:"stream" schema:"enum=stdout|stderr|unknown"`
	Tag        string     `json:"tag,omitempty" schema:"enum=F|P"`
	Timestamp  *time.Time `json:"timestamp,omitempty"`
	Malformed  bool       `json:"malformed"`
	Bytes      int64      `json:"bytes" schema:"min=0"`
	Path       string     `json:"path,omitempty" schema:"maxLength=1024"`
	Generation string     `json:"generation,omitempty" schema:"pattern=^lg_[0-9a-f]{32}$"`
	Offset     int64      `json:"offset,omitempty" schema:"min=0"`
	ChunkIndex int        `json:"chunk_index,omitempty" schema:"min=0"`
	LastChunk  bool       `json:"last_chunk"`
	Fragments  []string   `json:"fragments,omitempty" schema:"maxItems=256;itemPattern=^ev1_[0-9a-f]{32}$"`
	Complete   bool       `json:"complete"`
}

// AuditSummary is the projection of an audit event: who asked what of
// which object and the outcome. Request URIs, user agents and any request
// or response objects are raw evidence only.
type AuditSummary struct {
	AuditID      string         `json:"audit_id" schema:"maxLength=64"`
	Stage        string         `json:"stage" schema:"enum=RequestReceived|ResponseStarted|ResponseComplete|Panic"`
	Level        string         `json:"level" schema:"enum=Metadata|Request|RequestResponse"`
	Verb         string         `json:"verb" schema:"maxLength=32"`
	Username     string         `json:"username" schema:"maxLength=256"`
	Groups       []string       `json:"groups,omitempty" schema:"maxItems=32;itemMaxLength=256"`
	Impersonated string         `json:"impersonated_username,omitempty" schema:"maxLength=256"`
	SourceIPs    []string       `json:"source_ips,omitempty" schema:"maxItems=8;itemMaxLength=45"`
	Object       AuditObjectRef `json:"object"`
	ResponseCode int            `json:"response_code,omitempty"`
	Decision     string         `json:"authorization_decision,omitempty" schema:"maxLength=32"`
	HasObjects   bool           `json:"has_request_or_response_object"`
	Provider     string         `json:"provider,omitempty" schema:"enum=cloudwatch_logs"`
}

// SensorObservation is the projected view of one committed sensor record,
// safe for any principal holding projected read on the target.
type SensorObservation struct {
	Format       string           `json:"format" schema:"enum=drost.sentry.sensor-observation.v2"`
	EvidenceID   string           `json:"evidence_id" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	Identity     EvidenceIdentity `json:"identity"`
	Kind         string           `json:"kind" schema:"enum=process_exec|process_exit|file_access|socket_event|log_fragment|log_record|k8s_audit|inventory_revision|sensor_gap|sensor_heartbeat"`
	Plane        string           `json:"plane,omitempty" schema:"enum=process|file|flow|log|audit|inventory"`
	Target       string           `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Source       SensorSourceRef  `json:"source"`
	Scope        SensorScope      `json:"scope"`
	Workload     *WorkloadRef     `json:"workload,omitempty"`
	Times        SensorTimes      `json:"times"`
	Durability   Durability       `json:"durability"`
	Completeness Completeness     `json:"completeness"`
	// Uncertainties are bounded statements about this record (for example
	// source_clock_ahead_of_observation, attribution_unresolved).
	Uncertainties []string `json:"uncertainties,omitempty" schema:"maxItems=8;itemMaxLength=64"`
	JournalSeq    uint64   `json:"journal_sequence"`

	Process   *ProcessSummary      `json:"process,omitempty"`
	File      *FileSummary         `json:"file,omitempty"`
	Socket    *SocketEvent         `json:"socket,omitempty"`
	Log       *LogSummary          `json:"log,omitempty"`
	Audit     *AuditSummary        `json:"audit,omitempty"`
	Inventory *InventoryRevision   `json:"inventory,omitempty"`
	Gap       *SensorGapInfo       `json:"gap,omitempty"`
	Heartbeat *SensorHeartbeatInfo `json:"heartbeat,omitempty"`
}

// SensorSourceRef is the projected source identity.
type SensorSourceRef struct {
	Collector        string `json:"collector" schema:"enum=tetragon|sentry-cri|sentry-audit|sentry-cloudwatch|sentry-inventory|sentry-sensor"`
	CollectorVersion string `json:"collector_version" schema:"maxLength=64"`
	PolicyRevision   string `json:"policy_revision" schema:"pattern=^[0-9a-f]{64}$"`
	Hook             string `json:"hook,omitempty" schema:"maxLength=130"`
	NativeID         string `json:"native_id" schema:"maxLength=256"`
}

// Record uncertainty statements.
const (
	UncertainClockAhead      = "source_clock_ahead_of_observation"
	UncertainClockUnknown    = "source_time_unknown"
	UncertainCallEntryTime   = "occurred_at_is_call_entry_lower_bound"
	UncertainFileOutcome     = "file_operation_outcome_not_observed"
	UncertainSocketOwnerJoin = "socket_owner_joined_by_cookie"
	// UncertainSequenceGap: the producer's records just before this one
	// are not in custody (rejected, or acknowledged in a history a restore
	// rolled back).
	UncertainSequenceGap      = "records_before_this_one_not_in_custody"
	UncertainAttribution      = "attribution_unresolved"
	UncertainArgvLossy        = "arguments_not_exact"
	UncertainRuntimeHelper    = "container_runtime_helper_process"
	UncertainProcScan         = "process_found_by_scan_not_exec_event"
	UncertainPreNAT           = "socket_address_before_nat"
	UncertainAuditAssertion   = "audit_identity_is_apiserver_assertion"
	UncertainProviderDelivery = "provider_delivery_delayed_best_effort"
)

// ProjectSensor derives the safe projection of a validated sensor record.
// The store fills durability and the journal sequence.
// ArgvFingerprint computes ProcessSummary.ArgvFingerprint with the
// installation's fingerprint key, scoped to target.
func ArgvFingerprint(key []byte, target string, argv []byte) string {
	m := hmac.New(sha256.New, key)
	for _, part := range [][]byte{[]byte("drost.sentry.argv-fingerprint.v1"), []byte(target), argv} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(part)))
		m.Write(n[:])
		m.Write(part)
	}
	return "af1_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(m.Sum(nil)[:16]))
}

// ProjectSensor projects a sensor record. It holds no secret: keyed
// fields (ArgvFingerprint) are set by the store, which holds the key.
func ProjectSensor(r *SensorRecord, evidenceID string) SensorObservation {
	o := SensorObservation{
		Format: FormatSensorObservation, EvidenceID: evidenceID, Identity: r.Identity, Kind: r.Kind, Plane: r.Plane(),
		Target: r.Identity.Target, Scope: r.Scope, Workload: r.Workload, Times: r.Times, Completeness: r.Completeness,
		Source: SensorSourceRef{Collector: r.Source.Collector, CollectorVersion: r.Source.CollectorVersion, PolicyRevision: r.Source.PolicyRevision, Hook: r.Source.Hook, NativeID: r.Source.NativeID},
	}
	var unc []string
	if r.Times.OccurredAt == nil {
		unc = append(unc, UncertainClockUnknown)
	} else if r.Times.OccurredAt.Sub(r.Times.ObservedAt) > SourceAhead {
		unc = append(unc, UncertainClockAhead)
	}
	if r.Times.OccurredIsCallEntry {
		unc = append(unc, UncertainCallEntryTime)
	}
	if r.Workload != nil && r.Workload.Attribution == AttributionUnresolved {
		unc = append(unc, UncertainAttribution)
	}
	switch r.Kind {
	case SensorProcessExec:
		e := r.Exec
		s := &ProcessSummary{ExecID: e.Process.ExecID, PID: e.Process.PID, Binary: e.Process.Binary, Acquisition: e.Acquisition, UID: e.UID,
			ArgvForm: e.ArgvForm, ArgvBytes: len(e.Argv), ArgvTruncated: e.ArgvTruncated, RuntimeHelper: e.RuntimeHelper, Flags: e.Flags, OutcomeKnown: false}
		if e.Process.Binary != "" {
			s.BinaryName = path.Base(e.Process.Binary)
		}
		if e.Parent != nil {
			s.ParentExecID, s.ParentPID = e.Parent.ExecID, e.Parent.PID
		}
		if e.ArgvForm == ArgvJoinedLossy {
			unc = append(unc, UncertainArgvLossy)
		}
		if e.RuntimeHelper {
			unc = append(unc, UncertainRuntimeHelper)
		}
		if e.Acquisition == AcquireProcScan {
			unc = append(unc, UncertainProcScan)
		}
		o.Process = s
	case SensorProcessExit:
		x := r.Exit
		o.Process = &ProcessSummary{ExecID: x.Process.ExecID, PID: x.Process.PID, Binary: x.Process.Binary, Status: x.Status, Signal: x.Signal, OutcomeKnown: x.OutcomeKnown}
		if x.Process.Binary != "" {
			o.Process.BinaryName = path.Base(x.Process.Binary)
		}
	case SensorFileAccess:
		f := r.File
		o.File = &FileSummary{ExecID: f.Process.ExecID, PID: f.Process.PID, Operation: f.Operation, Access: f.Access, Path: f.Path, PathKind: f.PathKind, NewPath: f.NewPath, Result: f.Result, Errno: f.Errno}
		if f.Result == FileResultUnknown {
			unc = append(unc, UncertainFileOutcome)
		}
	case SensorSocket:
		s := *r.Socket
		o.Socket = &s
		unc = append(unc, UncertainPreNAT)
		if s.OwnerJoined {
			unc = append(unc, UncertainSocketOwnerJoin)
		}
	case SensorLogFragment:
		l := r.LogFrag
		o.Log = &LogSummary{Stream: l.Stream, Tag: l.Tag, Timestamp: l.Timestamp, Malformed: l.Malformed, Bytes: int64(len(l.Content)),
			Path: l.File.Path, Generation: l.File.Generation, Offset: l.File.Offset, ChunkIndex: l.ChunkIndex, LastChunk: l.LastChunk, Complete: l.LastChunk && !l.Malformed}
	case SensorLogRecord:
		l := r.LogRecord
		o.Log = &LogSummary{Stream: l.Stream, Bytes: l.Length, Fragments: l.Fragments, Complete: l.Complete, LastChunk: true}
	case SensorAudit:
		a := r.Audit
		s := &AuditSummary{AuditID: a.AuditID, Stage: a.Stage, Level: a.Level, Verb: a.Verb, Username: a.User.Username, Groups: a.User.Groups,
			SourceIPs: a.SourceIPs, Object: a.Object, ResponseCode: a.ResponseCode, Decision: a.Decision, HasObjects: a.HasRequest || a.HasResponse}
		if a.Impersonate != nil {
			s.Impersonated = a.Impersonate.Username
		}
		if a.Provider != nil {
			s.Provider = a.Provider.Service
			unc = append(unc, UncertainProviderDelivery)
		}
		unc = append(unc, UncertainAuditAssertion)
		o.Audit = s
	case SensorInventory:
		inv := *r.Inventory
		o.Inventory = &inv
	case SensorGap:
		g := *r.Gap
		o.Gap = &g
	case SensorHeartbeat:
		h := *r.Heartbeat
		o.Heartbeat = &h
	}
	if len(unc) > 8 {
		unc = unc[:8]
	}
	o.Uncertainties = unc
	return o
}

// SensorRawEvidence is the full decrypted sensor record for a principal
// holding evidence.raw_read on the target; every access is audited.
type SensorRawEvidence struct {
	Format      string       `json:"format" schema:"enum=drost.sentry.sensor-raw-evidence.v1"`
	EvidenceID  string       `json:"evidence_id" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	Record      SensorRecord `json:"record"`
	Durability  Durability   `json:"durability"`
	Verified    bool         `json:"verified"`
	AccessAudit string       `json:"access_audit_id" schema:"maxLength=64"`
}

// MaxSensorQueryLimit bounds one page of sensor observations.
const MaxSensorQueryLimit = 500

// SensorQuery is a bounded query over one target's sensor observations.
// Every filter narrows; the time range is over observed_at.
type SensorQuery struct {
	Target      string     `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Planes      []string   `json:"planes,omitempty" schema:"maxItems=6;itemPattern=^(process|file|flow|log|audit|inventory)$"`
	Kinds       []string   `json:"kinds,omitempty" schema:"maxItems=10;itemPattern=^(process_exec|process_exit|file_access|socket_event|log_fragment|log_record|k8s_audit|inventory_revision|sensor_gap|sensor_heartbeat)$"`
	Since       *time.Time `json:"since,omitempty"`
	Until       *time.Time `json:"until,omitempty"`
	NodeUID     string     `json:"node_uid,omitempty" schema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	PodUID      string     `json:"pod_uid,omitempty" schema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	ContainerID string     `json:"container_id,omitempty" schema:"pattern=^containerd://[0-9a-f]{64}$"`
	ExecID      string     `json:"exec_id,omitempty" schema:"maxLength=128"`
	AuditID     string     `json:"audit_id,omitempty" schema:"maxLength=64"`
	After       string     `json:"after,omitempty" schema:"maxLength=256"`
	Limit       int        `json:"limit,omitempty" schema:"min=1;max=500"`
}

// Validate checks cross-field constraints.
func (q *SensorQuery) Validate() error {
	if q.Since != nil && q.Until != nil && q.Until.Before(*q.Since) {
		return errors.New("until precedes since")
	}
	return nil
}

// SensorObservationPage is one page of a sensor query.
type SensorObservationPage struct {
	Observations []SensorObservation `json:"observations" schema:"maxItems=500"`
	Next         string              `json:"next,omitempty" schema:"maxLength=256"`
	Scanned      int                 `json:"scanned" schema:"min=0"`
}

// SensorSource registers one sensor producer: the target it writes, the
// cluster incarnation and (for node collectors) the node it is bound to,
// and the record kinds it may submit. A sensor principal can submit only
// within its registration; registration is an operator (admin) act.
type SensorSource struct {
	Format   string   `json:"format" schema:"enum=drost.sentry.sensor-source.v1"`
	Target   string   `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Producer string   `json:"producer" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Cluster  string   `json:"cluster" schema:"pattern=^kc_[0-9a-f]{32}$"`
	NodeUID  string   `json:"node_uid,omitempty" schema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	NodeName string   `json:"node_name,omitempty" schema:"pattern=^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"`
	Kinds    []string `json:"kinds" schema:"minItems=1;maxItems=10;itemPattern=^(process_exec|process_exit|file_access|socket_event|log_fragment|log_record|k8s_audit|inventory_revision|sensor_gap|sensor_heartbeat)$"`
	Planes   []string `json:"planes" schema:"minItems=1;maxItems=6;itemPattern=^(process|file|flow|log|audit|inventory)$"`
	// Enrollment names the binding a node source's agent enrolls through
	// (its credential is then issued only to a pod on its node).
	Enrollment string    `json:"enrollment,omitempty" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	CreatedAt  time.Time `json:"created_at"`
	// RetiredAt: the source no longer submits (its producer was replaced
	// or removed); its records stay, new ones are refused, and coverage no
	// longer lists it.
	RetiredAt     *time.Time `json:"retired_at,omitempty"`
	RetiredReason string     `json:"retired_reason,omitempty" schema:"maxLength=256"`
}

// SensorSourceRetireRequest is an admin request to retire a sensor source.
type SensorSourceRetireRequest struct {
	Target   string `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Producer string `json:"producer" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Reason   string `json:"reason" schema:"minLength=1;maxLength=256"`
}

// SensorSourceList lists a target's registered sensor sources.
type SensorSourceList struct {
	Sources []SensorSource `json:"sources" schema:"maxItems=10000"`
}

// SensorSourceRequest is an admin request to register a sensor source.
type SensorSourceRequest struct {
	Target   string   `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Producer string   `json:"producer" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Cluster  string   `json:"cluster" schema:"pattern=^kc_[0-9a-f]{32}$"`
	NodeUID  string   `json:"node_uid,omitempty" schema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	NodeName string   `json:"node_name,omitempty" schema:"pattern=^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"`
	Kinds    []string `json:"kinds" schema:"minItems=1;maxItems=10;itemPattern=^(process_exec|process_exit|file_access|socket_event|log_fragment|log_record|k8s_audit|inventory_revision|sensor_gap|sensor_heartbeat)$"`
	// Enrollment, for a node source, names the enrollment binding its
	// agent enrolls through instead of holding a distributed credential.
	Enrollment string `json:"enrollment,omitempty" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
}

// Validate checks that the kinds form a coherent source: node planes need
// a node, audit needs none, and every plane the source reports on is one it
// submits records for.
func (r *SensorSourceRequest) Validate() error {
	if r.Enrollment != "" && r.NodeUID == "" {
		return errors.New("only a node source enrolls (enrollment needs node_uid)")
	}
	planes := r.Planes()
	if len(planes) == 0 {
		return errors.New("a source submits records of at least one plane")
	}
	node := false
	for _, p := range planes {
		if nodePlanes[p] {
			node = true
		}
		if p == PlaneAudit && r.NodeUID != "" {
			return errors.New("an audit source is cluster-scoped and names no node")
		}
	}
	if node && r.NodeUID == "" {
		return errors.New("a source of node planes is bound to its node's UID")
	}
	return nil
}

// Planes returns the planes the request's kinds cover.
func (r *SensorSourceRequest) Planes() []string {
	var out []string
	for _, p := range SensorPlanes {
		for _, k := range r.Kinds {
			if sensorKindPlane[k] == p {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// Coverage states of one target/node/plane, from strongest to weakest.
const (
	CoverageVerified    = "verified"
	CoverageAvailable   = "available"
	CoverageDegraded    = "degraded"
	CoverageStale       = "stale"
	CoverageUnavailable = "unavailable"
	// CoverageDenied: the source lacks a permission it needs (the reason
	// names it); CoverageDisabled: configured off.
	CoverageDenied        = "denied"
	CoverageDisabled      = "disabled"
	CoverageUnsupported   = "unsupported"
	CoverageNotConfigured = "not_configured"
)

// CoverageInterval is one span of a plane's coverage history.
type CoverageInterval struct {
	From   time.Time  `json:"from"`
	To     *time.Time `json:"to,omitempty"`
	State  string     `json:"state" schema:"enum=verified|available|degraded|stale|unavailable|denied|disabled|unsupported|not_configured"`
	Reason string     `json:"reason,omitempty" schema:"maxLength=256"`
}

// PlaneCoverage is the coverage of one plane on one node for a target.
type PlaneCoverage struct {
	Plane           string             `json:"plane" schema:"enum=process|file|flow|log|audit|inventory"`
	State           string             `json:"state" schema:"enum=verified|available|degraded|stale|unavailable|denied|disabled|unsupported|not_configured"`
	Reason          string             `json:"reason,omitempty" schema:"maxLength=256"`
	LastHeartbeatAt *time.Time         `json:"last_heartbeat_at,omitempty"`
	LastEventAt     *time.Time         `json:"last_event_at,omitempty"`
	ProbeVerifiedAt *time.Time         `json:"probe_verified_at,omitempty"`
	LostKnown       int64              `json:"lost_known" schema:"min=0"`
	LossUncertain   bool               `json:"loss_uncertain"`
	Gaps            int64              `json:"gaps" schema:"min=0"`
	History         []CoverageInterval `json:"history" schema:"maxItems=32"`
}

// NodeCoverage is one node's (or, for audit, the cluster's) coverage.
type NodeCoverage struct {
	Cluster  string          `json:"cluster" schema:"pattern=^kc_[0-9a-f]{32}$"`
	NodeUID  string          `json:"node_uid,omitempty" schema:"maxLength=36"`
	NodeName string          `json:"node_name,omitempty" schema:"maxLength=253"`
	Producer string          `json:"producer" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Planes   []PlaneCoverage `json:"planes" schema:"maxItems=6"`
}

// SensorCoverage is a target's per-node, per-plane coverage at a moment.
// HTTP capture coverage is independent and reported by /v1/health.
type SensorCoverage struct {
	Format      string         `json:"format" schema:"enum=drost.sentry.sensor-coverage.v1"`
	Target      string         `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	GeneratedAt time.Time      `json:"generated_at"`
	Sources     []NodeCoverage `json:"sources" schema:"maxItems=1000"`
}

// sanitizeFact keeps a projected string within the Fact value grammar.
func sanitizeFact(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= 128 {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("_.:/-", r):
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// FactValue returns s in the bounded fact grammar ([A-Za-z0-9_.:/-]{0,128});
// other characters become underscores.
func FactValue(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "_")
	}
	return sanitizeFact(s)
}
