package contract

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"
)

// E05 sensor evidence (docs/e05-sensor-contract.md). Node and audit
// collectors submit sensor records: a format separate from the HTTP-shaped
// producer records, carried through the same custody catalog under the same
// evidence identity (installation, target, producer, epoch, sequence), so a
// sensor record has an ordinary ev1_ evidence ID, encrypted envelope,
// journal position, archive state and retention. Nothing in a sensor record
// is expressed as an HTTP field, and no E01-E04 format changes meaning.
const (
	FormatSensorRecord      = "drost.sentry.sensor-record.v1"
	FormatSensorBatch       = "drost.sentry.sensor-batch.v1"
	FormatSensorObservation = "drost.sentry.sensor-observation.v2"
	FormatSensorRawEvidence = "drost.sentry.sensor-raw-evidence.v1"
	FormatSensorSource      = "drost.sentry.sensor-source.v1"
	FormatSensorCoverage    = "drost.sentry.sensor-coverage.v1"
)

// Evidence planes. A plane is what a coverage statement is about; a record
// kind belongs to exactly one plane (gaps and heartbeats name theirs).
const (
	PlaneProcess   = "process"
	PlaneFile      = "file"
	PlaneFlow      = "flow"
	PlaneLog       = "log"
	PlaneAudit     = "audit"
	PlaneInventory = "inventory"
)

// SensorPlanes lists the planes in a stable order.
var SensorPlanes = []string{PlaneProcess, PlaneFile, PlaneFlow, PlaneLog, PlaneAudit, PlaneInventory}

// Sensor record kinds.
const (
	SensorProcessExec = "process_exec"
	SensorProcessExit = "process_exit"
	SensorFileAccess  = "file_access"
	SensorSocket      = "socket_event"
	SensorLogFragment = "log_fragment"
	SensorLogRecord   = "log_record"
	SensorAudit       = "k8s_audit"
	SensorInventory   = "inventory_revision"
	SensorGap         = "sensor_gap"
	SensorHeartbeat   = "sensor_heartbeat"
)

// SensorKinds lists the kinds in a stable order.
var SensorKinds = []string{SensorProcessExec, SensorProcessExit, SensorFileAccess, SensorSocket, SensorLogFragment, SensorLogRecord, SensorAudit, SensorInventory, SensorGap, SensorHeartbeat}

var sensorKindPlane = map[string]string{
	SensorProcessExec: PlaneProcess,
	SensorProcessExit: PlaneProcess,
	SensorFileAccess:  PlaneFile,
	SensorSocket:      PlaneFlow,
	SensorLogFragment: PlaneLog,
	SensorLogRecord:   PlaneLog,
	SensorAudit:       PlaneAudit,
	SensorInventory:   PlaneInventory,
}

// IsSensorKind reports whether kind is a sensor record kind.
func IsSensorKind(kind string) bool { return slices.Contains(SensorKinds, kind) }

// IsSensorPlane reports whether plane is a sensor plane.
func IsSensorPlane(plane string) bool { return slices.Contains(SensorPlanes, plane) }

// Identifier grammars of sensor records.
const (
	// ClusterIDPattern names a cluster incarnation (see ClusterIncarnation).
	ClusterIDPattern = `^kc_[0-9a-f]{32}$`
	// KubeUIDPattern is a Kubernetes object UID.
	KubeUIDPattern = `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`
	// BootIDPattern is a Linux boot_id (also a UUID).
	BootIDPattern = KubeUIDPattern
	// ContainerIDPattern is a runtime-qualified container ID. Only
	// containerd is in the qualified profile (KD-13).
	ContainerIDPattern = `^containerd://[0-9a-f]{64}$`
	// KubeNamePattern is a DNS-1123 subdomain (object names).
	KubeNamePattern = `^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`
	// KubeLabelNamePattern is a DNS-1123 label (namespaces, container names).
	KubeLabelNamePattern = `^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`
)

var (
	clusterIDRE   = regexp.MustCompile(ClusterIDPattern)
	kubeUIDRE     = regexp.MustCompile(KubeUIDPattern)
	containerIDRE = regexp.MustCompile(ContainerIDPattern)
)

// ClusterIncarnationDomain separates cluster incarnation hashing.
const ClusterIncarnationDomain = "drost.sentry.cluster-incarnation.v1"

// ClusterIncarnation derives the cluster incarnation ID from the SHA-256
// fingerprint of the API server's verified trust anchor (the cluster CA
// certificate) and the UID of the kube-system namespace. Recreating a
// cluster under the same name, context or API URL changes the namespace UID
// (and normally the CA), so evidence from two incarnations never merges.
func ClusterIncarnation(caFingerprint, kubeSystemUID string) string {
	sum := domainHash(ClusterIncarnationDomain, caFingerprint, kubeSystemUID)
	return "kc_" + fmt.Sprintf("%x", sum[:16])
}

// ValidClusterID reports whether s is a cluster incarnation ID.
func ValidClusterID(s string) bool { return clusterIDRE.MatchString(s) }

// ValidKubeUID reports whether s is a Kubernetes UID.
func ValidKubeUID(s string) bool { return kubeUIDRE.MatchString(s) }

// ValidContainerID reports whether s is a qualified container ID.
func ValidContainerID(s string) bool { return containerIDRE.MatchString(s) }

// Clock domains of a source occurrence time.
const (
	ClockNodeRealtime = "node_realtime"
	ClockAPIServer    = "apiserver"
	ClockProvider     = "provider"
	ClockUnknown      = "unknown"
)

// SensorScope is where a record was observed: the cluster incarnation and,
// for node planes, the node's UID and the boot it was observed in. Nested
// (shared-kernel) nodes share one boot ID; the node UID still separates
// them. Audit and cluster inventory records have no node.
type SensorScope struct {
	Cluster  string `json:"cluster" schema:"pattern=^kc_[0-9a-f]{32}$"`
	NodeUID  string `json:"node_uid,omitempty" schema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	NodeName string `json:"node_name,omitempty" schema:"pattern=^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"`
	BootID   string `json:"boot_id,omitempty" schema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
}

// Attribution of a record to a workload.
const (
	// AttributionObserved: the source itself reported the binding (for
	// example the collector read the process's cgroup).
	AttributionObserved = "observed"
	// AttributionMetadata: the binding was derived by joining a source fact
	// (container ID, log path) to inventory valid at the record's time.
	AttributionMetadata = "metadata_derived"
	// AttributionUnresolved: no binding could be established; the record is
	// kept with its source facts and the reason.
	AttributionUnresolved = "unresolved"
)

// OwnerRef names a workload's controlling owner as of the record's time.
type OwnerRef struct {
	Kind string `json:"kind" schema:"pattern=^[A-Za-z][A-Za-z0-9]{0,62}$"`
	Name string `json:"name" schema:"pattern=^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"`
	UID  string `json:"uid" schema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
}

// WorkloadRef binds a record to the pod and container lifetime it belongs
// to. Names are informational as of the record's time; UIDs and the
// container instance (container ID) are the identity.
type WorkloadRef struct {
	Attribution   string    `json:"attribution" schema:"enum=observed|metadata_derived|unresolved"`
	Namespace     string    `json:"namespace,omitempty" schema:"pattern=^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"`
	NamespaceUID  string    `json:"namespace_uid,omitempty" schema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	PodUID        string    `json:"pod_uid,omitempty" schema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	PodName       string    `json:"pod_name,omitempty" schema:"pattern=^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"`
	ContainerID   string    `json:"container_id,omitempty" schema:"pattern=^containerd://[0-9a-f]{64}$"`
	ContainerName string    `json:"container_name,omitempty" schema:"pattern=^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"`
	RestartCount  *int      `json:"restart_count,omitempty" schema:"min=0"`
	Owner         *OwnerRef `json:"owner,omitempty"`
	// Reason states why an unresolved record has no binding.
	Reason string `json:"reason,omitempty" schema:"enum=no_container|container_unknown|metadata_expired|host_process|outside_scope"`
}

func (w *WorkloadRef) validate() error {
	switch w.Attribution {
	case AttributionUnresolved:
		if w.Reason == "" || w.PodUID != "" {
			return errors.New("an unresolved workload has a reason and no pod UID")
		}
	case AttributionObserved, AttributionMetadata:
		if w.PodUID == "" || w.Namespace == "" || w.Reason != "" {
			return errors.New("a resolved workload names its namespace and pod UID and has no unresolved reason")
		}
	}
	return nil
}

// SensorSourceInfo identifies the source that produced a record and its
// meaning. native_id is the source's own event identity (Tetragon exec ID
// plus event time, audit ID plus stage, log file generation plus offset,
// provider event ID); retries and replays keep it, so a repeated delivery
// is recognizable as the same source event.
type SensorSourceInfo struct {
	Collector        string `json:"collector" schema:"enum=tetragon|sentry-cri|sentry-audit|sentry-cloudwatch|sentry-inventory|sentry-sensor"`
	CollectorVersion string `json:"collector_version" schema:"maxLength=64"`
	// PolicyRevision is the digest of the observation policy (collector
	// configuration and tracing policies) in force.
	PolicyRevision string `json:"policy_revision" schema:"pattern=^[0-9a-f]{64}$"`
	Hook           string `json:"hook,omitempty" schema:"pattern=^[a-z_]{1,32}:[A-Za-z0-9_./-]{1,96}$"`
	NativeID       string `json:"native_id" schema:"maxLength=256"`
}

// SensorTimes keeps every clock separate. occurred_at is the source's own
// time of the event in its clock domain (absent when the source states
// none); exported_at is when the source emitted it; observed_at is the
// earliest Sentry-controlled collection point (the adapter reading the
// source), never a time assigned after batching; sealed_at is the local
// spool seal; provider_available_at is when a provider (CloudWatch) made the
// event readable. A source clock ahead of observation is uncertainty, not a
// reason to rewrite either time.
type SensorTimes struct {
	OccurredAt    *time.Time `json:"occurred_at,omitempty"`
	OccurredClock string     `json:"occurred_clock" schema:"enum=node_realtime|apiserver|provider|unknown"`
	// OccurredIsCallEntry: occurred_at is when the call that produced the
	// event was entered (a return probe of a blocking call, such as an
	// accept that waited for a connection); the event itself happened
	// between occurred_at and observed_at.
	OccurredIsCallEntry bool       `json:"occurred_is_call_entry,omitempty"`
	ExportedAt          *time.Time `json:"exported_at,omitempty"`
	ProviderAvailableAt *time.Time `json:"provider_available_at,omitempty"`
	ObservedAt          time.Time  `json:"observed_at"`
	SealedAt            time.Time  `json:"sealed_at"`
}

// SourceAhead is how far a source clock may lead observation before the
// record says so; it is reported, never corrected.
const SourceAhead = 2 * time.Second

func (t *SensorTimes) validate() error {
	if t.SealedAt.Before(t.ObservedAt) {
		return errors.New("sealed_at precedes observed_at")
	}
	if (t.OccurredAt == nil) != (t.OccurredClock == ClockUnknown) {
		return errors.New("occurred_at is absent exactly when occurred_clock is unknown")
	}
	if t.OccurredIsCallEntry && t.OccurredAt == nil {
		return errors.New("occurred_is_call_entry needs occurred_at")
	}
	return nil
}

// ProcessRef identifies a process lifetime: the source's exec identity on
// that node and boot. The PID alone is reusable and never an identity.
type ProcessRef struct {
	ExecID string `json:"exec_id" schema:"maxLength=128"`
	PID    uint32 `json:"pid" schema:"max=4194304"`
	Binary string `json:"binary,omitempty" schema:"maxLength=4096"`
}

// Argument forms: how faithfully the source delivered argv.
const (
	// ArgvExact: NUL-separated argument bytes exactly as executed.
	ArgvExact = "exact_nul_separated"
	// ArgvJoinedLossy: the source joined arguments with spaces (quoting
	// some) and may have replaced invalid UTF-8; argument boundaries and
	// bytes are not recoverable (Tetragon's export does this).
	ArgvJoinedLossy = "collector_joined_lossy"
	// ArgvUnavailable: the source supplied no arguments.
	ArgvUnavailable = "unavailable"
)

// Process acquisition: a kernel exec event, or a process found by scanning
// /proc (at collector start or by a polling fallback), which proves the
// process existed, not when or how it was executed.
const (
	AcquireKernelEvent = "kernel_event"
	AcquireProcScan    = "procfs_scan"
)

// ProcessExec is one exec of a process image.
type ProcessExec struct {
	Process     ProcessRef  `json:"process"`
	Parent      *ProcessRef `json:"parent,omitempty"`
	Acquisition string      `json:"acquisition" schema:"enum=kernel_event|procfs_scan"`
	StartedAt   *time.Time  `json:"started_at,omitempty"`
	UID         *uint32     `json:"uid,omitempty"`
	AUID        *uint32     `json:"auid,omitempty"`
	// Argv holds the argument bytes in the form named by argv_form; it is
	// raw evidence and never projected. Cwd likewise.
	Argv          []byte `json:"argv,omitempty" schema:"maxLength=174764"`
	ArgvForm      string `json:"argv_form" schema:"enum=exact_nul_separated|collector_joined_lossy|unavailable"`
	ArgvTruncated bool   `json:"argv_truncated"`
	Cwd           []byte `json:"cwd,omitempty" schema:"maxLength=5464"`
	// BinaryBytes carries the binary path's exact bytes when they are not
	// valid UTF-8 (process.binary then holds the U+FFFD projection).
	BinaryBytes []byte `json:"binary_bytes,omitempty" schema:"maxLength=5464"`
	// Flags are the source's own exec flags (for example execve, clone,
	// procFS, rootcwd, inInitTree, truncArgs).
	Flags []string `json:"flags,omitempty" schema:"maxItems=16;itemPattern=^[A-Za-z]{1,32}$"`
	// RuntimeHelper marks container runtime processes that run in the
	// container's cgroup before or beside its workload (runc init, OCI
	// hooks); they are attributed but are not workload activity.
	RuntimeHelper bool `json:"runtime_helper"`
	// PIDNamespace is the inode of the process's PID namespace when the
	// source reports it.
	PIDNamespace uint64   `json:"pid_namespace,omitempty"`
	Capabilities []string `json:"capabilities_effective,omitempty" schema:"maxItems=64;itemPattern=^[A-Z_]{1,40}$"`
}

func (p *ProcessExec) validate() error {
	if p.Process.ExecID == "" {
		return errors.New("a process exec names the process's exec identity")
	}
	if (p.ArgvForm == ArgvUnavailable) != (len(p.Argv) == 0 && !p.ArgvTruncated) {
		return errors.New("argv is absent exactly when argv_form is unavailable")
	}
	if len(p.BinaryBytes) > 0 && utf8.Valid(p.BinaryBytes) {
		return errors.New("binary_bytes is only carried for a binary path that is not valid UTF-8")
	}
	return nil
}

// ProcessExit is the end of a process lifetime as observed.
type ProcessExit struct {
	Process ProcessRef `json:"process"`
	// Status is the exit status when the process exited normally; Signal
	// names the terminating signal otherwise. Both absent: the source did
	// not report an outcome (for example a zero status the source omits),
	// stated in outcome_known.
	Status       *int32 `json:"status,omitempty" schema:"min=0;max=255"`
	Signal       string `json:"signal,omitempty" schema:"pattern=^SIG[A-Z0-9+-]{1,16}$"`
	OutcomeKnown bool   `json:"outcome_known"`
}

// File operations and their observed results.
const (
	FileOpOpen        = "open"
	FileOpPermission  = "permission_check"
	FileOpRename      = "rename"
	FileOpUnlink      = "unlink"
	FileOpTruncate    = "truncate"
	FileOpChmod       = "chmod"
	FileResultAllowed = "allowed"
	FileResultRefused = "refused"
	FileResultError   = "error"
	FileResultUnknown = "unknown"
)

// FileAccess is one observed file operation: what was attempted (the path
// as the process supplied it, or the kernel's resolved path, as path_kind
// says) and, when the hook reports it, the result. A command line naming a
// file is never a file access.
type FileAccess struct {
	Process   ProcessRef `json:"process"`
	Operation string     `json:"operation" schema:"enum=open|permission_check|rename|unlink|truncate|chmod"`
	// Access is the requested access (read, write, read_write, exec) when
	// the hook reports it.
	Access    string `json:"access,omitempty" schema:"enum=read|write|read_write|exec|other"`
	Path      string `json:"path" schema:"maxLength=4096"`
	PathBytes []byte `json:"path_bytes,omitempty" schema:"maxLength=5464"`
	// PathKind: process_supplied (as passed to the call, possibly relative
	// or through a symlink) or kernel_resolved (the kernel's path for the
	// opened file).
	PathKind string `json:"path_kind" schema:"enum=process_supplied|kernel_resolved"`
	// NewPath is a rename's destination.
	NewPath string `json:"new_path,omitempty" schema:"maxLength=4096"`
	Result  string `json:"result" schema:"enum=allowed|refused|error|unknown"`
	Errno   int    `json:"errno,omitempty" schema:"min=1;max=4095"`
	// Mode is the file mode string the source reported (for example
	// -rw-r--r--).
	Mode string `json:"mode,omitempty" schema:"pattern=^[-a-zA-Z]{10}$"`
}

func (f *FileAccess) validate() error {
	if (f.Result == FileResultRefused || f.Result == FileResultError) != (f.Errno != 0) {
		return errors.New("refused and error results carry an errno; allowed and unknown results do not")
	}
	if (f.Operation == FileOpRename) != (f.NewPath != "") {
		return errors.New("only a rename names new_path")
	}
	return nil
}

// Socket event semantics. Each names what the source actually saw; none is
// a delivered request, a payload or proof of data movement.
const (
	SocketConnectAttempt = "connect_attempt"
	SocketStateChange    = "state_change"
	SocketAccept         = "accept"
	SocketClose          = "close"
)

// SocketEvent is one socket-layer observation. Addresses are what the
// socket held (address_view): for a connect, the destination the process
// asked for, which is a Service virtual IP before any NAT; the pod that
// answered is not observed here.
type SocketEvent struct {
	Process     *ProcessRef `json:"process,omitempty"`
	Semantics   string      `json:"semantics" schema:"enum=connect_attempt|state_change|accept|close"`
	Protocol    string      `json:"protocol" schema:"enum=tcp|udp"`
	Family      string      `json:"family" schema:"enum=inet|inet6"`
	LocalAddr   string      `json:"local_addr,omitempty" schema:"maxLength=45"`
	LocalPort   uint16      `json:"local_port,omitempty"`
	RemoteAddr  string      `json:"remote_addr" schema:"maxLength=45"`
	RemotePort  uint16      `json:"remote_port"`
	AddressView string      `json:"address_view" schema:"enum=socket_pre_nat"`
	Direction   string      `json:"direction" schema:"enum=outbound|inbound|unknown"`
	OldState    string      `json:"old_state,omitempty" schema:"pattern=^TCP_[A-Z0-9_]{2,16}$"`
	NewState    string      `json:"new_state,omitempty" schema:"pattern=^TCP_[A-Z0-9_]{2,16}$"`
	// Cookie is the kernel socket cookie: one socket's identity on that
	// node and boot, linking its attempt, state changes and close.
	Cookie string `json:"cookie,omitempty" schema:"pattern=^[0-9]{1,20}$"`
	// OwnerJoined: the process and workload are the socket's owner as
	// observed at its connect or accept, joined by the cookie, not the
	// context the event ran in (state changes run in softirq and timer
	// context, on behalf of whichever task was current).
	OwnerJoined bool `json:"owner_joined_by_cookie,omitempty"`
}

func (s *SocketEvent) validate() error {
	for _, a := range []string{s.LocalAddr, s.RemoteAddr} {
		if a == "" {
			continue
		}
		ip, err := netip.ParseAddr(a)
		if err != nil || (s.Family == "inet") != ip.Is4() {
			return fmt.Errorf("socket address %q is not an address of family %s", a, s.Family)
		}
	}
	if s.RemoteAddr == "" {
		return errors.New("a socket event names the remote address")
	}
	if s.Semantics == SocketStateChange && (s.OldState == "" || s.NewState == "") {
		return errors.New("a state change names the old and new state")
	}
	return nil
}

// CRI log streams and tags.
const (
	LogStdout  = "stdout"
	LogStderr  = "stderr"
	LogUnknown = "unknown"
	LogFull    = "F"
	LogPartial = "P"
)

// LogFileRef identifies the exact physical bytes of a log fragment: the
// container log file (by its path under the pod log root and its file
// generation: device and inode plus the container instance) and the byte
// range within that generation.
type LogFileRef struct {
	Path       string `json:"path" schema:"maxLength=1024"`
	Device     uint64 `json:"device"`
	Inode      uint64 `json:"inode"`
	Generation string `json:"generation" schema:"pattern=^lg_[0-9a-f]{32}$"`
	Offset     int64  `json:"offset" schema:"min=0"`
	Length     int64  `json:"length" schema:"min=1"`
}

// MaxLogChunk bounds one fragment's content; a longer physical line is
// carried as consecutive chunks (chunk_index, last_chunk) of one line.
const MaxLogChunk = 64 << 10

// LogFragment is one physical CRI log line (or one chunk of an oversized
// line) with its exact source bytes. A malformed line keeps its bytes with
// stream unknown and no parsed fields.
type LogFragment struct {
	File      LogFileRef `json:"file"`
	Stream    string     `json:"stream" schema:"enum=stdout|stderr|unknown"`
	Tag       string     `json:"tag,omitempty" schema:"enum=F|P"`
	Timestamp *time.Time `json:"timestamp,omitempty"`
	Malformed bool       `json:"malformed"`
	// Content is the message bytes after the CRI prefix (the whole line
	// when malformed); raw evidence, never projected.
	Content    []byte `json:"content" schema:"maxLength=87384"`
	ChunkIndex int    `json:"chunk_index" schema:"min=0"`
	LastChunk  bool   `json:"last_chunk"`
	// LineSHA256 digests the entire physical line (all chunks).
	LineSHA256 string `json:"line_sha256,omitempty" schema:"pattern=^[0-9a-f]{64}$"`
}

func (l *LogFragment) validate() error {
	if len(l.Content) > MaxLogChunk {
		return fmt.Errorf("a log fragment carries at most %d content bytes", MaxLogChunk)
	}
	if l.Malformed != (l.Stream == LogUnknown) || (l.Malformed && (l.Tag != "" || l.Timestamp != nil)) {
		return errors.New("a malformed fragment has stream unknown and no parsed tag or timestamp")
	}
	if !l.Malformed && (l.Tag == "" || l.Timestamp == nil) {
		return errors.New("a parsed fragment has its tag and timestamp")
	}
	if l.LastChunk != (l.LineSHA256 != "") {
		return errors.New("the last chunk of a line, and only it, carries the line digest")
	}
	return nil
}

// LogRecord is a derived logical message: the fragments it reassembles, in
// order, by evidence ID. Its bytes are the fragments' content; it carries
// only their length and digest, so the physical records stay the evidence.
type LogRecord struct {
	Stream    string    `json:"stream" schema:"enum=stdout|stderr"`
	Fragments []string  `json:"fragments" schema:"minItems=1;maxItems=256;itemPattern=^ev1_[0-9a-f]{32}$"`
	Length    int64     `json:"length" schema:"min=0"`
	SHA256    string    `json:"sha256" schema:"pattern=^[0-9a-f]{64}$"`
	Complete  bool      `json:"complete"`
	FirstAt   time.Time `json:"first_at"`
	LastAt    time.Time `json:"last_at"`
}

// Kubernetes audit stages.
const (
	AuditStageReceived = "RequestReceived"
	AuditStageStarted  = "ResponseStarted"
	AuditStageComplete = "ResponseComplete"
	AuditStagePanic    = "Panic"
)

// AuditUser is an API server's statement of the requesting identity; it
// is an assertion in the API server's trust context, not proof of who
// operated a credential.
type AuditUser struct {
	Username string   `json:"username" schema:"maxLength=256"`
	UID      string   `json:"uid,omitempty" schema:"maxLength=128"`
	Groups   []string `json:"groups,omitempty" schema:"maxItems=32;itemMaxLength=256"`
}

// AuditObjectRef is the audited object.
type AuditObjectRef struct {
	Resource    string `json:"resource,omitempty" schema:"maxLength=128"`
	Subresource string `json:"subresource,omitempty" schema:"maxLength=128"`
	Namespace   string `json:"namespace,omitempty" schema:"maxLength=63"`
	Name        string `json:"name,omitempty" schema:"maxLength=253"`
	APIGroup    string `json:"api_group,omitempty" schema:"maxLength=253"`
	APIVersion  string `json:"api_version,omitempty" schema:"maxLength=64"`
	UID         string `json:"uid,omitempty" schema:"maxLength=64"`
}

// ProviderDelivery records how a provider delivered an audit event.
type ProviderDelivery struct {
	Service   string `json:"service" schema:"enum=cloudwatch_logs"`
	Region    string `json:"region" schema:"pattern=^[a-z]{2}(-[a-z]+)+-[0-9]$"`
	LogGroup  string `json:"log_group" schema:"maxLength=512"`
	LogStream string `json:"log_stream" schema:"maxLength=512"`
	EventID   string `json:"event_id" schema:"maxLength=128"`
}

// MaxAuditOriginal bounds the original audit line kept as raw evidence.
const MaxAuditOriginal = 1 << 20

// AuditEvent is one Kubernetes API audit event at one stage. The
// projection keeps the request's who/what/outcome; the request URI, user
// agent and any request/response objects are raw evidence only. Original is
// the exact source line. An exec subresource records the API request to
// start a session, not what ran inside it.
type AuditEvent struct {
	AuditID     string         `json:"audit_id" schema:"maxLength=64"`
	Stage       string         `json:"stage" schema:"enum=RequestReceived|ResponseStarted|ResponseComplete|Panic"`
	Level       string         `json:"level" schema:"enum=Metadata|Request|RequestResponse"`
	Verb        string         `json:"verb" schema:"maxLength=32"`
	User        AuditUser      `json:"user"`
	Impersonate *AuditUser     `json:"impersonated_user,omitempty"`
	SourceIPs   []string       `json:"source_ips,omitempty" schema:"maxItems=8;itemMaxLength=45"`
	Object      AuditObjectRef `json:"object"`
	// ResponseCode is absent before the response stages.
	ResponseCode int `json:"response_code,omitempty" schema:"min=100;max=599"`
	// Decision is the authorization decision annotation (allow, forbid).
	Decision     string            `json:"authorization_decision,omitempty" schema:"maxLength=32"`
	RequestAt    *time.Time        `json:"request_received_at,omitempty"`
	StageAt      time.Time         `json:"stage_at"`
	RequestURI   string            `json:"request_uri,omitempty" schema:"maxLength=8192"`
	UserAgent    string            `json:"user_agent,omitempty" schema:"maxLength=512"`
	HasRequest   bool              `json:"has_request_object"`
	HasResponse  bool              `json:"has_response_object"`
	Original     []byte            `json:"original" schema:"maxLength=1398104"`
	Provider     *ProviderDelivery `json:"provider,omitempty"`
	OriginalTrim bool              `json:"original_truncated"`
}

func (a *AuditEvent) validate() error {
	if a.AuditID == "" || len(a.Original) == 0 {
		return errors.New("an audit event names its audit ID and keeps its original bytes")
	}
	if len(a.Original) > MaxAuditOriginal {
		return fmt.Errorf("an audit original is at most %d bytes", MaxAuditOriginal)
	}
	for _, s := range a.SourceIPs {
		if _, err := netip.ParseAddr(s); err != nil {
			return fmt.Errorf("source IP %q is not an address", s)
		}
	}
	return nil
}

// Inventory object kinds and changes.
const (
	InvPod       = "pod"
	InvNode      = "node"
	InvNamespace = "namespace"
	ChangeAdded  = "added"
	ChangeUpdate = "modified"
	ChangeDelete = "deleted"
	ChangeRelist = "relist_snapshot"
)

// InventoryContainer is one container instance of a pod as of a revision.
type InventoryContainer struct {
	Name         string     `json:"name" schema:"pattern=^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"`
	ContainerID  string     `json:"container_id,omitempty" schema:"pattern=^containerd://[0-9a-f]{64}$"`
	RestartCount int        `json:"restart_count" schema:"min=0"`
	ImageDigest  string     `json:"image_digest,omitempty" schema:"maxLength=256"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
	Init         bool       `json:"init"`
}

// InventoryRevision is one observed revision of a Kubernetes object: only
// the identity and lifetime fields Sentry needs (never a full pod spec or
// environment values).
type InventoryRevision struct {
	Object          string               `json:"object" schema:"enum=pod|node|namespace"`
	UID             string               `json:"uid" schema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	Name            string               `json:"name" schema:"pattern=^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"`
	Namespace       string               `json:"namespace,omitempty" schema:"pattern=^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"`
	ResourceVersion string               `json:"resource_version" schema:"maxLength=64"`
	Change          string               `json:"change" schema:"enum=added|modified|deleted|relist_snapshot"`
	NodeName        string               `json:"node_name,omitempty" schema:"pattern=^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"`
	Phase           string               `json:"phase,omitempty" schema:"maxLength=32"`
	PodIPs          []string             `json:"pod_ips,omitempty" schema:"maxItems=4;itemMaxLength=45"`
	Owner           *OwnerRef            `json:"owner,omitempty"`
	Containers      []InventoryContainer `json:"containers,omitempty" schema:"maxItems=64"`
	BootID          string               `json:"boot_id,omitempty" schema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	Deleted         *time.Time           `json:"deletion_timestamp,omitempty"`
}

// Sensor gap reasons: why a plane's evidence is missing or uncertain.
const (
	GapSourceUnavailable  = "source_unavailable"
	GapSourceDisabled     = "source_disabled"
	GapPermissionDenied   = "permission_denied"
	GapKernelDrop         = "kernel_drop"
	GapParserLoss         = "parser_loss"
	GapFiltered           = "filtered"
	GapExportLoss         = "export_loss"
	GapTransportLoss      = "transport_loss"
	GapSpoolCapacity      = "spool_capacity"
	GapEnrichmentFailed   = "enrichment_failed"
	GapAttributionExpired = "attribution_expired"
	GapCounterReset       = "counter_reset"
	GapCollectorRestart   = "collector_restart"
	GapLogTruncated       = "log_truncated"
	GapLogUnreadRotated   = "log_unread_generation_lost"
	GapLogDeleted         = "log_deleted"
	GapAuditStageMissing  = "audit_stage_missing"
	GapWatchRelist        = "watch_relist"
	GapSourceStalled      = "source_stalled"
)

// SensorGapInfo states a loss or uncertainty interval for one plane at the
// record's scope. count is exact when count_known; otherwise the interval
// is uncertain and count, when present, is a lower bound. A counter reset
// never reads as zero loss.
type SensorGapInfo struct {
	Plane      string    `json:"plane" schema:"enum=process|file|flow|log|audit|inventory"`
	Reason     string    `json:"reason" schema:"enum=source_unavailable|source_disabled|permission_denied|kernel_drop|parser_loss|filtered|export_loss|transport_loss|spool_capacity|enrichment_failed|attribution_expired|counter_reset|collector_restart|log_truncated|log_unread_generation_lost|log_deleted|audit_stage_missing|watch_relist|source_stalled"`
	FirstAt    time.Time `json:"first_at"`
	LastAt     time.Time `json:"last_at"`
	Count      int64     `json:"count" schema:"min=0"`
	CountKnown bool      `json:"count_known"`
	// Detail is a bounded, secret-free explanation (a counter name, a file
	// generation, a missing permission).
	Detail string `json:"detail,omitempty" schema:"maxLength=256"`
}

// Plane states a collector reports for itself.
const (
	SourceAvailable   = "available"
	SourceDegraded    = "degraded"
	SourceUnavailable = "unavailable"
	SourceDisabled    = "disabled"
	SourceDenied      = "denied"
	SourceUnsupported = "unsupported"
)

// PlaneStatus is a collector's report on one plane. Counters are the
// source's own, in counter_epoch (a new epoch after a collector restart or
// counter reset, so a lower value is never read as negative loss).
type PlaneStatus struct {
	Plane        string `json:"plane" schema:"enum=process|file|flow|log|audit|inventory"`
	State        string `json:"state" schema:"enum=available|degraded|unavailable|disabled|denied|unsupported"`
	Reason       string `json:"reason,omitempty" schema:"maxLength=256"`
	CounterEpoch string `json:"counter_epoch" schema:"pattern=^[0-9a-z]{8,32}$"`
	EventsTotal  uint64 `json:"events_total"`
	// LostTotal is the collector's own loss counter in this counter epoch
	// (events it reports dropping); losses stated by gap records carry
	// their counts there and are not repeated here.
	LostTotal   uint64     `json:"lost_total"`
	LossKnown   bool       `json:"loss_known"`
	LastEventAt *time.Time `json:"last_event_at,omitempty"`
	// ProbeVerifiedAt is the last time an induced probe event was observed
	// end to end on this plane.
	ProbeVerifiedAt *time.Time `json:"probe_verified_at,omitempty"`
	BacklogRecords  int64      `json:"backlog_records" schema:"min=0"`
}

// HeartbeatInterval and StaleAfter are the declared coverage clock.
const (
	HeartbeatInterval = 10 * time.Second
	StaleAfter        = 30 * time.Second
)

// SensorHeartbeatInfo is a collector's periodic statement of its planes.
// A running collector process proves nothing about a plane by itself; the
// plane states and counters do, and their absence is staleness.
type SensorHeartbeatInfo struct {
	IntervalSeconds int           `json:"interval_seconds" schema:"min=1;max=300"`
	Planes          []PlaneStatus `json:"planes" schema:"minItems=1;maxItems=6"`
	SpoolUsedBytes  int64         `json:"spool_used_bytes" schema:"min=0"`
	SpoolMaxBytes   int64         `json:"spool_max_bytes" schema:"min=0"`
}

// SensorRecord is what a sensor producer submits after sealing it in its
// local spool. Exactly one payload section matches the kind.
type SensorRecord struct {
	Format       string           `json:"format" schema:"enum=drost.sentry.sensor-record.v1"`
	Identity     EvidenceIdentity `json:"identity"`
	Kind         string           `json:"kind" schema:"enum=process_exec|process_exit|file_access|socket_event|log_fragment|log_record|k8s_audit|inventory_revision|sensor_gap|sensor_heartbeat"`
	Source       SensorSourceInfo `json:"source"`
	Scope        SensorScope      `json:"scope"`
	Workload     *WorkloadRef     `json:"workload,omitempty"`
	Times        SensorTimes      `json:"times"`
	Completeness Completeness     `json:"completeness"`

	Exec      *ProcessExec         `json:"process_exec,omitempty"`
	Exit      *ProcessExit         `json:"process_exit,omitempty"`
	File      *FileAccess          `json:"file_access,omitempty"`
	Socket    *SocketEvent         `json:"socket_event,omitempty"`
	LogFrag   *LogFragment         `json:"log_fragment,omitempty"`
	LogRecord *LogRecord           `json:"log_record,omitempty"`
	Audit     *AuditEvent          `json:"k8s_audit,omitempty"`
	Inventory *InventoryRevision   `json:"inventory_revision,omitempty"`
	Gap       *SensorGapInfo       `json:"sensor_gap,omitempty"`
	Heartbeat *SensorHeartbeatInfo `json:"sensor_heartbeat,omitempty"`
}

// Plane returns the plane the record belongs to.
func (r *SensorRecord) Plane() string {
	switch {
	case r.Kind == SensorGap && r.Gap != nil:
		return r.Gap.Plane
	case r.Kind == SensorHeartbeat:
		return ""
	}
	return sensorKindPlane[r.Kind]
}

// nodePlanes are planes whose records are observed on a node.
var nodePlanes = map[string]bool{PlaneProcess: true, PlaneFile: true, PlaneFlow: true, PlaneLog: true}

// Validate performs semantic checks beyond the schema: exactly one payload
// section of the record's kind, scope consistent with the plane, ordered
// times, and each payload's own rules.
func (r *SensorRecord) Validate() error {
	if err := r.Identity.Validate(); err != nil {
		return err
	}
	if !IsSensorKind(r.Kind) {
		return fmt.Errorf("unknown sensor kind %q", r.Kind)
	}
	sections := map[string]bool{
		SensorProcessExec: r.Exec != nil, SensorProcessExit: r.Exit != nil, SensorFileAccess: r.File != nil,
		SensorSocket: r.Socket != nil, SensorLogFragment: r.LogFrag != nil, SensorLogRecord: r.LogRecord != nil,
		SensorAudit: r.Audit != nil, SensorInventory: r.Inventory != nil, SensorGap: r.Gap != nil, SensorHeartbeat: r.Heartbeat != nil,
	}
	n := 0
	for kind, present := range sections {
		if present {
			n++
			if kind != r.Kind {
				return fmt.Errorf("a %s record cannot carry a %s section", r.Kind, kind)
			}
		}
	}
	if n != 1 {
		return fmt.Errorf("a %s record carries exactly its %s section", r.Kind, r.Kind)
	}
	if err := r.Times.validate(); err != nil {
		return err
	}
	plane := r.Plane()
	if nodePlanes[plane] && r.Scope.NodeUID == "" {
		return fmt.Errorf("%s records are observed on a node and name its UID", r.Kind)
	}
	if r.Kind == SensorHeartbeat {
		// A node agent states node planes and names its node; an audit
		// source is cluster-scoped and states the audit plane only.
		node, audit := false, false
		for _, p := range r.Heartbeat.Planes {
			if p.Plane == PlaneAudit {
				audit = true
			} else {
				node = true
			}
		}
		switch {
		case node && audit:
			return errors.New("a heartbeat states node planes or the audit plane, not both")
		case audit && r.Scope.NodeUID != "":
			return errors.New("an audit heartbeat is cluster-scoped and names no node")
		case !audit && r.Scope.NodeUID == "":
			return errors.New("a heartbeat of node planes names its node")
		}
	}
	if plane == PlaneAudit && r.Scope.NodeUID != "" {
		return errors.New("audit records are cluster-scoped and name no node")
	}
	if r.Workload != nil {
		if err := r.Workload.validate(); err != nil {
			return err
		}
	} else if nodePlanes[plane] && r.Kind != SensorGap {
		return errors.New("node-plane records state their workload attribution, resolved or not")
	}
	if (r.Completeness.Status == CompletenessComplete) != (len(r.Completeness.Reasons) == 0) {
		return errors.New("complete records have no incompleteness reasons and incomplete records have at least one")
	}
	switch r.Kind {
	case SensorProcessExec:
		return r.Exec.validate()
	case SensorFileAccess:
		return r.File.validate()
	case SensorSocket:
		return r.Socket.validate()
	case SensorLogFragment:
		return r.LogFrag.validate()
	case SensorAudit:
		return r.Audit.validate()
	case SensorGap:
		if r.Gap.LastAt.Before(r.Gap.FirstAt) {
			return errors.New("a gap's last_at precedes its first_at")
		}
	case SensorHeartbeat:
		seen := map[string]bool{}
		for _, p := range r.Heartbeat.Planes {
			if seen[p.Plane] {
				return fmt.Errorf("heartbeat lists plane %s twice", p.Plane)
			}
			seen[p.Plane] = true
		}
	}
	return nil
}

// MaxSensorBatchRecords bounds the records of one sensor batch (the
// schema tag below repeats it).
const MaxSensorBatchRecords = 500

// SensorBatch is a producer's batch of sealed sensor records.
type SensorBatch struct {
	Format  string         `json:"format" schema:"enum=drost.sentry.sensor-batch.v1"`
	Records []SensorRecord `json:"records" schema:"minItems=1;maxItems=500"`
}
