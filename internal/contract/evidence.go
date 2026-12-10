package contract

import (
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Record and document format identifiers. A format string names an exact
// schema version; readers reject formats they do not know instead of
// guessing.
const (
	FormatProducerRecord   = "drost.sentry.producer-record.v1"
	FormatProducerRecordV2 = "drost.sentry.producer-record.v2"
	FormatObservation      = "drost.sentry.observation.v1"
	FormatRawEvidence      = "drost.sentry.raw-evidence.v1"
)

// Record kinds. stream_segment and connection exist only in producer-record
// v2 (docs/e02-edge-contract.md section 3).
const (
	KindHTTPTransaction = "http_transaction"
	KindCaptureGap      = "capture_gap"
	KindStreamSegment   = "stream_segment"
	KindConnection      = "connection"
)

// Transaction stages of a v2 http_transaction record. An absent stage means
// final (every v1 record is final).
const (
	StageOpen      = "open"
	StageFinal     = "final"
	StageAbandoned = "abandoned"
)

// Durability states. Without an archive every committed record is
// local_durable with archive state local_only. With an archive (E03,
// docs/e03-custody-contract.md section 8.4) a record is pending until its
// segment's commitment proof is durable (remote_committed); overdue means
// pending longer than the configured bound (not a loss claim);
// confirmed_lost means reconciliation established that no committed copy
// exists and the required local copy is gone or corrupt. Clients must
// treat unknown archive states as not remotely committed.
const (
	DurabilityProducerSealed = "producer_sealed"
	DurabilityLocalDurable   = "local_durable"
	ArchiveLocalOnly         = "local_only"
	ArchivePending           = "pending"
	ArchiveCommitted         = "remote_committed"
	ArchiveOverdue           = "overdue"
	ArchiveLost              = "confirmed_lost"
)

// Completeness of a captured transaction. A record can be internally
// integrity-valid and still capture-incomplete.
const (
	CompletenessComplete   = "complete"
	CompletenessIncomplete = "incomplete"
)

// Body termination reasons.
const (
	TermEOF              = "eof"
	TermNoBody           = "no_body"
	TermClientAborted    = "client_aborted"
	TermPrefixDrained    = "upstream_prefix_then_drained"
	TermDrainTimeLimit   = "drain_time_limit"
	TermClientIdle       = "client_idle_timeout"
	TermDrainByteLimit   = "drain_byte_limit"
	TermNotReceived      = "not_received_early_block"
	TermEarlyBlockDrain  = "early_block_bounded_drain"
	TermUpstreamError    = "upstream_error"
	TermClientWriteError = "client_write_error"
	TermCaptureFailed    = "capture_write_failed"
	TermHijacked         = "connection_upgraded"
	// TermInProgress (v2): the stream is still open (open-stage records).
	TermInProgress = "in_progress"
	// TermGatewayRestart (v2): the gateway stopped while the stream was
	// open (abandoned records); bytes after the last sealed segment were
	// not retained.
	TermGatewayRestart = "gateway_restart"
)

// Response origins.
const (
	OriginUpstream = "upstream"
	OriginSentry   = "sentry"
)

// Request dispositions at the gateway.
const (
	DispositionForwarded     = "forwarded"
	DispositionDenied        = "denied"
	DispositionProbe         = "verification_probe"
	DispositionCaptureReject = "capture_unavailable_rejected"
	DispositionUpstreamError = "upstream_error"
	// DispositionProtocolRefused (v2): Sentry answered a request the gateway
	// does not forward (for example CONNECT) without contacting upstream.
	DispositionProtocolRefused = "protocol_refused"
	// DispositionProbeRejected (v2): the request carried the reserved
	// verification probe header but failed probe authentication, freshness,
	// target or replay checks. Sentry answered it; it never reaches upstream.
	DispositionProbeRejected = "probe_rejected"
	// DispositionOriginRejected (v2): an l7_trusted listener did not admit
	// the request (not from a trusted proxy presenting the origin token).
	// Sentry answered it; it never reaches upstream.
	DispositionOriginRejected = "origin_rejected"
)

// Capture failure policies (per target, chosen at install time).
const (
	CaptureAvailabilityPreferred = "availability_preferred"
	CaptureEvidenceRequired      = "evidence_required"
)

// Blob parts carried by an HTTP transaction record.
const (
	PartRequestBody   = "request_body"
	PartResponseBody  = "response_body"
	PartUpgradeClient = "upgrade_client_to_server"
	PartUpgradeServer = "upgrade_server_to_client"
)

// ValidPart reports whether part is a known blob part.
func ValidPart(part string) bool {
	switch part {
	case PartRequestBody, PartResponseBody, PartUpgradeClient, PartUpgradeServer:
		return true
	}
	return false
}

// BlobRef binds a record to an uploaded, digest-verified blob.
type BlobRef struct {
	Part   string `json:"part" schema:"enum=request_body|response_body|upgrade_client_to_server|upgrade_server_to_client"`
	SHA256 string `json:"sha256" schema:"pattern=^[0-9a-f]{64}$"`
	Size   int64  `json:"size" schema:"min=0"`
}

// BodyAccounting records exactly what happened to one byte stream. Received
// counts bytes read from the sender, forwarded counts bytes delivered to the
// next hop, retained counts bytes stored as evidence. Declared is the sender's
// Content-Length (-1 when absent).
type BodyAccounting struct {
	Declared    int64  `json:"declared_length" schema:"min=-1"`
	Received    int64  `json:"received_bytes" schema:"min=0"`
	Forwarded   int64  `json:"forwarded_bytes" schema:"min=0"`
	Retained    int64  `json:"retained_bytes" schema:"min=0"`
	SHA256      string `json:"sha256,omitempty" schema:"pattern=^[0-9a-f]{64}$"`
	Complete    bool   `json:"complete"`
	Termination string `json:"termination" schema:"enum=eof|no_body|client_aborted|client_idle_timeout|upstream_prefix_then_drained|drain_time_limit|drain_byte_limit|not_received_early_block|early_block_bounded_drain|upstream_error|client_write_error|capture_write_failed|connection_upgraded|in_progress|gateway_restart"`
	Part        string `json:"part,omitempty" schema:"enum=request_body|response_body|upgrade_client_to_server|upgrade_server_to_client"`
}

// TLSInfo is the locally observed TLS state of the client connection.
// ClientCertVerified and ClientCertSHA256 (the leaf certificate's SHA-256
// fingerprint) are recorded by v2 gateways; the certificate itself is not.
type TLSInfo struct {
	Version            string `json:"version" schema:"maxLength=16"`
	CipherSuite        string `json:"cipher_suite" schema:"maxLength=64"`
	ServerName         string `json:"server_name,omitempty" schema:"maxLength=255"`
	NegotiatedALPN     string `json:"negotiated_alpn,omitempty" schema:"maxLength=32"`
	ClientCertPresent  bool   `json:"client_certificate_present"`
	ClientCertVerified bool   `json:"client_certificate_verified,omitempty"`
	ClientCertSHA256   string `json:"client_certificate_sha256,omitempty" schema:"pattern=^[0-9a-f]{64}$"`
	Observed           string `json:"observed" schema:"enum=local"`
	// ChannelBinding is an opt-in TLS exporter commitment, independently
	// derivable by that TLS peer. It carries no authority.
	ChannelBinding string `json:"channel_binding,omitempty" schema:"pattern=^[a-z2-7]{26}$"`
}

// Listener kinds (v2).
const (
	ListenerDirect    = "direct"
	ListenerProxyV2   = "proxy_v2"
	ListenerL7Trusted = "l7_trusted"
)

// ListenerInfo names the gateway listener that accepted a connection.
type ListenerInfo struct {
	ID   string `json:"id" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Kind string `json:"kind" schema:"enum=direct|proxy_v2|l7_trusted"`
}

// PROXY header outcomes.
const (
	ProxyAccepted          = "accepted"
	ProxyLocal             = "local_command"
	ProxyUnsupportedFamily = "unsupported_family"
	ProxyInvalid           = "invalid"
	ProxyTimeout           = "timeout"
	ProxyOversized         = "oversized"
	ProxySenderNotAllowed  = "sender_not_allowed"
)

// ProxyHeader is what a PROXY protocol v2 sender asserted on a restricted
// listener. The asserted addresses are claims of the sender; the socket peer
// stays in Connection.
type ProxyHeader struct {
	Version     int      `json:"version" schema:"min=2;max=2"`
	Command     string   `json:"command,omitempty" schema:"enum=proxy|local"`
	Family      string   `json:"family,omitempty" schema:"enum=tcp4|tcp6|unix|unspec|udp4|udp6"`
	SourceIP    string   `json:"source_ip,omitempty" schema:"maxLength=45"`
	SourcePort  int      `json:"source_port,omitempty" schema:"min=0;max=65535"`
	DestIP      string   `json:"destination_ip,omitempty" schema:"maxLength=45"`
	DestPort    int      `json:"destination_port,omitempty" schema:"min=0;max=65535"`
	HeaderBytes int      `json:"header_bytes" schema:"min=0;max=65551"`
	TLVTypes    []int    `json:"tlv_types,omitempty" schema:"maxItems=64"`
	Outcome     string   `json:"outcome" schema:"enum=accepted|local_command|unsupported_family|invalid|timeout|oversized|sender_not_allowed"`
	Notes       []string `json:"notes,omitempty" schema:"maxItems=8;itemMaxLength=64"`
}

// Origin authentication outcomes for a trusted L7 proxy.
const (
	OriginAuthVerified = "verified"
	OriginAuthMissing  = "missing"
	OriginAuthInvalid  = "invalid"
)

// Connection is the actual transport peer and listener. The peer is what the
// socket reported; it is never replaced by a forwarded claim or a PROXY
// header.
type Connection struct {
	ConnectionID string        `json:"connection_id" schema:"pattern=^[a-z2-7]{26}$"`
	PeerAddress  string        `json:"peer_address" schema:"maxLength=64"`
	PeerIP       string        `json:"peer_ip" schema:"maxLength=45"`
	PeerPort     string        `json:"peer_port" schema:"maxLength=5"`
	LocalAddress string        `json:"local_address" schema:"maxLength=64"`
	TLS          *TLSInfo      `json:"tls,omitempty"`
	Listener     *ListenerInfo `json:"listener,omitempty"`
	Proxy        *ProxyHeader  `json:"proxy,omitempty"`
	OriginAuth   string        `json:"origin_auth,omitempty" schema:"enum=verified|missing|invalid"`
}

// Client identity resolution (v2).
const (
	ResolutionResolved   = "resolved"
	ResolutionUnresolved = "unresolved"

	MethodDirect          = "direct"
	MethodProxyProtocolV2 = "proxy_protocol_v2"
	MethodTrustedL7Header = "trusted_l7_header"
	MethodNone            = "none"

	// DirectTrustRule is the implicit rule of the E01 direct-edge profile.
	DirectTrustRule = "direct-edge-v1"
)

// Unresolved identity reasons.
const (
	UnresolvedSenderNotAllowed   = "sender_not_allowed"
	UnresolvedProxyInvalid       = "proxy_header_invalid"
	UnresolvedProxyLocal         = "proxy_local_command"
	UnresolvedProxyFamily        = "proxy_unsupported_family"
	UnresolvedOriginAuth         = "origin_not_authenticated"
	UnresolvedAssertionMissing   = "assertion_missing"
	UnresolvedAssertionInvalid   = "assertion_invalid"
	UnresolvedAssertionViolation = "assertion_contract_violation"
)

// ClientIdentity is the resolved network client: a network source, never a
// person or actor. In the E01 direct-edge profile (and every v1 record) the
// only method is "direct": the socket peer. A v2 gateway can also resolve the
// client through a restricted PROXY v2 sender or one authenticated trusted L7
// proxy; when a known proxy does not supply a valid assertion, the identity
// is unresolved, with its reason, and never falls back to the proxy address.
// Forwarded headers from anyone else stay untrusted claims.
type ClientIdentity struct {
	Method        string `json:"method" schema:"enum=direct|proxy_protocol_v2|trusted_l7_header|none"`
	TrustRule     string `json:"trust_rule" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	IP            string `json:"ip" schema:"maxLength=45"`
	Resolution    string `json:"resolution,omitempty" schema:"enum=resolved|unresolved"`
	TrustRevision int    `json:"trust_revision,omitempty" schema:"min=1"`
	Port          int    `json:"port,omitempty" schema:"min=0;max=65535"`
	Assertion     string `json:"assertion,omitempty" schema:"enum=proxy_v2_source|xff_rightmost"`
	Reason        string `json:"reason,omitempty" schema:"enum=sender_not_allowed|proxy_header_invalid|proxy_local_command|proxy_unsupported_family|origin_not_authenticated|assertion_missing|assertion_invalid|assertion_contract_violation"`
}

// Resolved reports whether the identity names a qualified client address.
// Records without a resolution field (v1, direct) are resolved.
func (c ClientIdentity) Resolved() bool {
	return c.Resolution != ResolutionUnresolved && c.IP != ""
}

// SourceKey is the grouping key for a connection-level identity: peer:<ip>
// for direct identity (unchanged from E01), client:<ip> for identity
// resolved through a trusted proxy, and unresolved:<connection_id>
// otherwise. For HTTP transactions use HTTPSourceKey.
func SourceKey(c ClientIdentity, connectionID string) string {
	switch {
	case !c.Resolved():
		return "unresolved:" + connectionID
	case c.Method == MethodDirect || c.Method == "":
		return "peer:" + c.IP
	default:
		return "client:" + c.IP
	}
}

// HTTPSourceKey is the grouping key of an HTTP transaction. Unresolved
// clients are never merged into one source: on a trusted L7 listener the
// proxy pools many clients onto one connection, so only the request is
// attributable (unresolved:<connection_id>/<stream_seq>); elsewhere a
// connection carries one client (unresolved:<connection_id>).
func HTTPSourceKey(h *HTTPTransaction) string {
	key := SourceKey(h.ClientIdentity, h.Connection.ConnectionID)
	if !h.ClientIdentity.Resolved() && h.Connection.Listener != nil && h.Connection.Listener.Kind == ListenerL7Trusted {
		key += "/" + strconv.Itoa(h.StreamSeq)
	}
	return key
}

// HTTPRequest is the semantic request as parsed by the gateway. Bounds are
// set above what the gateway listener can accept (64 KiB of request line and
// headers), so attacker-shaped requests cannot make their own evidence
// fail validation.
type HTTPRequest struct {
	Method           string              `json:"method" schema:"maxLength=65536"`
	Scheme           string              `json:"scheme" schema:"enum=http|https"`
	Host             string              `json:"host" schema:"maxLength=65536"`
	RequestURI       string              `json:"request_uri" schema:"maxLength=65536"`
	Proto            string              `json:"proto" schema:"maxLength=16"`
	Headers          map[string][]string `json:"headers" schema:"maxProperties=20000"`
	Trailers         map[string][]string `json:"trailers,omitempty" schema:"maxProperties=20000"`
	TransferEncoding []string            `json:"transfer_encoding,omitempty" schema:"maxItems=8"`
	ExpectContinue   bool                `json:"expect_continue"`
	Body             BodyAccounting      `json:"body"`
	Opaque           []OpaqueValue       `json:"opaque_values,omitempty" schema:"maxItems=40001"`
	// Modifications (v2) lists changes Sentry made to the request before
	// forwarding it, for example a removed h2c upgrade offer. Headers record
	// what the client sent.
	Modifications []string `json:"sentry_modifications,omitempty" schema:"maxItems=8;itemMaxLength=64"`
}

// HTTPResponse is the response delivered to the client.
type HTTPResponse struct {
	Status       int                 `json:"status" schema:"min=0;max=999"`
	Origin       string              `json:"origin" schema:"enum=upstream|sentry"`
	SentryReason string              `json:"sentry_reason,omitempty" schema:"maxLength=64"`
	HeaderSent   bool                `json:"header_sent"`
	Headers      map[string][]string `json:"headers" schema:"maxProperties=70000"`
	Trailers     map[string][]string `json:"trailers,omitempty" schema:"maxProperties=70000"`
	FirstByteAt  *time.Time          `json:"first_byte_at,omitempty"`
	Body         BodyAccounting      `json:"body"`
	Opaque       []OpaqueValue       `json:"opaque_values,omitempty" schema:"maxItems=140000"`
	// Modifications lists changes Sentry made to the upstream response
	// before delivering it (v2), for example a removed Alt-Svc header.
	Modifications []string `json:"sentry_modifications,omitempty" schema:"maxItems=8;itemMaxLength=64"`
}

// UpstreamAttempt records whether and how the gateway contacted the upstream.
// Attempts (v2) lists every observed attempt, including retries.
type UpstreamAttempt struct {
	Attempted bool            `json:"attempted"`
	Address   string          `json:"address,omitempty" schema:"maxLength=255"`
	Error     string          `json:"error,omitempty" schema:"maxLength=256"`
	Attempts  []AttemptRecord `json:"attempts,omitempty" schema:"maxItems=16"`
}

// Upgrade records bytes relayed after a protocol switch (101).
type Upgrade struct {
	Protocol       string         `json:"protocol" schema:"maxLength=64"`
	ClientToServer BodyAccounting `json:"client_to_server"`
	ServerToClient BodyAccounting `json:"server_to_client"`
}

// PolicyDecision is the gateway's local policy evaluation for one request.
type PolicyDecision struct {
	PolicySetRevision uint64           `json:"policy_set_revision"`
	Evaluated         bool             `json:"evaluated"`
	Matches           []PolicyMatch    `json:"matches,omitempty" schema:"maxItems=64"`
	Detections        []DetectionMatch `json:"detections,omitempty" schema:"maxItems=64"`
	Disposition       string           `json:"disposition" schema:"enum=forwarded|denied|verification_probe|capture_unavailable_rejected|upstream_error|protocol_refused|probe_rejected|origin_rejected"`
	Canonicalization  string           `json:"canonicalization" schema:"enum=drost.sentry.http-canon.v1"`
	PathDeterminate   bool             `json:"path_determinate"`
	QueryDeterminate  bool             `json:"query_determinate"`
	// Inspection (v2) records pre-forward body inspection, when a body
	// policy required it.
	Inspection *BodyInspection `json:"body_inspection,omitempty"`
}

// PolicyMatch is one policy that matched (or would have matched in simulate
// mode) a request.
type PolicyMatch struct {
	PolicyID      string `json:"policy_id" schema:"pattern=^po_[a-z2-7]{26}$"`
	Revision      int    `json:"revision" schema:"min=1"`
	ActionID      string `json:"action_id" schema:"pattern=^ac_[a-z2-7]{26}$"`
	Kind          string `json:"kind" schema:"enum=deny|exemption"`
	Mode          string `json:"mode" schema:"enum=simulate|enforce"`
	Effect        string `json:"effect" schema:"enum=denied|would_deny|exempted|would_exempt"`
	Indeterminate bool   `json:"indeterminate"`
}

// Probe marks a request as a platform verification probe. Probes are never
// forwarded upstream and never feed detection. AssumedSource (v2) is the
// client address a probe asked the gateway to evaluate it as (to verify a
// source clause); the connection still records the actual peer.
type Probe struct {
	ProbeID       string `json:"probe_id" schema:"pattern=^pb_[a-z2-7]{26}$"`
	Expected      string `json:"expected" schema:"enum=deny|pass"`
	AssumedSource string `json:"assumed_source,omitempty" schema:"maxLength=45"`
}

// HTTPTransaction is the semantic HTTP evidence for one request/response.
// The v2 fields identify the request (request_id, stream_seq), keep
// client-supplied request IDs as claims, and describe live publication: an
// open-stage record precedes stream segments, and the final (or abandoned)
// record lists every segment of every part.
type HTTPTransaction struct {
	Connection      Connection          `json:"connection"`
	ClientIdentity  ClientIdentity      `json:"client_identity"`
	ForwardedClaims map[string][]string `json:"forwarded_claims,omitempty" schema:"maxProperties=16"`
	RequestID       string              `json:"request_id,omitempty" schema:"pattern=^rq_[a-z2-7]{26}$"`
	StreamSeq       int                 `json:"stream_seq,omitempty" schema:"min=1"`
	RequestIDClaims []string            `json:"request_id_claims,omitempty" schema:"maxItems=8;itemMaxLength=1024"`
	Stage           string              `json:"stage,omitempty" schema:"enum=open|final|abandoned"`
	Segments        []PartManifest      `json:"segments,omitempty" schema:"maxItems=4"`
	Request         HTTPRequest         `json:"request"`
	Response        HTTPResponse        `json:"response"`
	Upgrade         *Upgrade            `json:"upgrade,omitempty"`
	Upstream        UpstreamAttempt     `json:"upstream"`
	Decision        PolicyDecision      `json:"decision"`
	Probe           *Probe              `json:"probe,omitempty"`
}

// CaptureGap records traffic the gateway handled without durable capture:
// requests forwarded or rejected while the spool was full or failing, and
// transactions that were open when a gateway process stopped
// (abandoned_in_flight). Their content is lost; the gap makes that explicit.
type CaptureGap struct {
	Reason            string    `json:"reason" schema:"enum=spool_capacity|spool_write_error|abandoned_in_flight|connection_records_suppressed"`
	FirstAt           time.Time `json:"first_at"`
	LastAt            time.Time `json:"last_at"`
	Requests          int64     `json:"requests" schema:"min=0"`
	ForwardedRequests int64     `json:"forwarded_requests" schema:"min=0"`
	RejectedRequests  int64     `json:"rejected_requests" schema:"min=0"`
}

// Capture profiles. A semantic_full gateway records every transaction; a
// hit_only gateway records only those a policy or a detector matched.
const (
	CaptureProfileSemanticFull = "semantic_full"
	CaptureProfileHitOnly      = "hit_only"
)

// CapturePolicyRef identifies the capture configuration in force.
type CapturePolicyRef struct {
	Profile       string `json:"profile" schema:"enum=semantic_full|hit_only"`
	FailurePolicy string `json:"failure_policy" schema:"enum=availability_preferred|evidence_required"`
	Digest        string `json:"digest" schema:"pattern=^[0-9a-f]{64}$"`
}

// Completeness explains whether the record captured the whole transaction.
type Completeness struct {
	Status  string   `json:"status" schema:"enum=complete|incomplete"`
	Reasons []string `json:"reasons,omitempty" schema:"maxItems=16;itemMaxLength=64"`
}

// ProducerRecord is what a producer submits after sealing a record in its
// local spool. Bodies are uploaded separately as blobs and bound here by
// digest; the record commit makes them visible atomically.
//
// This unified type carries both formats. A v1 record (E01 gateways) is
// validated against the frozen v1 schema (ProducerRecordV1) and keeps exactly
// its E01 meaning; every v2 addition is an optional field, so a v1 record
// re-marshals byte for byte. v2 adds the stream_segment and connection kinds,
// live stages and the provenance in docs/e02-edge-contract.md.
type ProducerRecord struct {
	Format        string            `json:"format" schema:"enum=drost.sentry.producer-record.v1|drost.sentry.producer-record.v2"`
	Identity      EvidenceIdentity  `json:"identity"`
	Kind          string            `json:"kind" schema:"enum=http_transaction|capture_gap|stream_segment|connection"`
	CapturePolicy CapturePolicyRef  `json:"capture_policy"`
	ObservedAt    time.Time         `json:"observed_at"`
	CompletedAt   time.Time         `json:"completed_at"`
	SealedAt      time.Time         `json:"sealed_at"`
	Completeness  Completeness      `json:"completeness"`
	HTTP          *HTTPTransaction  `json:"http,omitempty"`
	Gap           *CaptureGap       `json:"gap,omitempty"`
	Segment       *StreamSegment    `json:"segment,omitempty"`
	Conn          *ConnectionRecord `json:"connection_record,omitempty"`
	Blobs         []BlobRef         `json:"blobs" schema:"maxItems=4"`
}

// V2 reports whether the record uses producer-record v2.
func (r *ProducerRecord) V2() bool { return r.Format == FormatProducerRecordV2 }

// Stage returns the transaction stage of an http_transaction record (final
// when absent).
func (r *ProducerRecord) Stage() string {
	if r.HTTP == nil || r.HTTP.Stage == "" {
		return StageFinal
	}
	return r.HTTP.Stage
}

// Validate performs semantic checks beyond the schema.
func (r *ProducerRecord) Validate() error {
	if err := r.Identity.Validate(); err != nil {
		return err
	}
	if r.CompletedAt.Before(r.ObservedAt) || r.SealedAt.Before(r.CompletedAt) {
		return errors.New("timestamps must satisfy observed_at <= completed_at <= sealed_at")
	}
	if !r.V2() {
		if err := r.validateV1(); err != nil {
			return err
		}
	}
	sections := 0
	for _, present := range []bool{r.HTTP != nil, r.Gap != nil, r.Segment != nil, r.Conn != nil} {
		if present {
			sections++
		}
	}
	if sections != 1 {
		return errors.New("a record carries exactly one of the http, gap, segment and connection_record sections")
	}
	switch r.Kind {
	case KindHTTPTransaction:
		if r.HTTP == nil {
			return errors.New("http_transaction records carry exactly the http section")
		}
	case KindCaptureGap:
		if r.Gap == nil || len(r.Blobs) != 0 {
			return errors.New("capture_gap records carry only the gap section and no blobs")
		}
	case KindStreamSegment:
		if r.Segment == nil {
			return errors.New("stream_segment records carry exactly the segment section")
		}
		if err := r.Segment.validate(r.Blobs); err != nil {
			return err
		}
	case KindConnection:
		if r.Conn == nil || len(r.Blobs) != 0 {
			return errors.New("connection records carry only the connection_record section and no blobs")
		}
		if err := r.Conn.validate(); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for _, b := range r.Blobs {
		if seen[b.Part] {
			return fmt.Errorf("blob part %s appears twice", b.Part)
		}
		seen[b.Part] = true
	}
	if r.HTTP != nil {
		c := r.HTTP.Connection
		if c.TLS != nil && c.TLS.ChannelBinding != "" &&
			(!r.V2() || c.TLS.Version != "TLS 1.3" || c.TLS.Observed != "local" ||
				c.Listener == nil || c.Listener.Kind != ListenerProxyV2 || c.Proxy == nil ||
				c.Proxy.Outcome != ProxyAccepted || !r.HTTP.ClientIdentity.Resolved()) {
			return errors.New("TLS channel binding requires resolved PROXY v2 TLS 1.3 HTTP evidence")
		}
		if err := r.validateHTTP(seen); err != nil {
			return err
		}
	}
	if (r.Completeness.Status == CompletenessComplete) != (len(r.Completeness.Reasons) == 0) {
		return errors.New("complete records have no incompleteness reasons and incomplete records have at least one")
	}
	return nil
}

// validateV1 holds the E01 record to its E01 meaning: direct identity, one
// record per transaction, no v2 sections.
func (r *ProducerRecord) validateV1() error {
	if r.Kind != KindHTTPTransaction && r.Kind != KindCaptureGap {
		return fmt.Errorf("record kind %s requires producer-record v2", r.Kind)
	}
	if r.Segment != nil || r.Conn != nil {
		return errors.New("producer-record v1 carries no segment or connection_record section")
	}
	if h := r.HTTP; h != nil {
		if h.RequestID != "" || h.StreamSeq != 0 || len(h.RequestIDClaims) > 0 || h.Stage != "" || len(h.Segments) > 0 ||
			h.Connection.Listener != nil || h.Connection.Proxy != nil || h.Connection.OriginAuth != "" ||
			h.ClientIdentity.Resolution != "" || h.ClientIdentity.TrustRevision != 0 || h.ClientIdentity.Port != 0 ||
			h.ClientIdentity.Assertion != "" || h.ClientIdentity.Reason != "" || len(h.Upstream.Attempts) > 0 ||
			h.Decision.Inspection != nil || len(h.Response.Modifications) > 0 || len(h.Request.Modifications) > 0 || h.Decision.Disposition == DispositionProtocolRefused || h.Decision.Disposition == DispositionProbeRejected || h.Decision.Disposition == DispositionOriginRejected ||
			(h.Probe != nil && h.Probe.AssumedSource != "") {
			return errors.New("producer-record v1 carries none of the v2 fields")
		}
		if h.ClientIdentity.Method != MethodDirect || h.ClientIdentity.TrustRule != DirectTrustRule {
			return errors.New("producer-record v1 client identity is direct-edge-v1")
		}
	}
	return nil
}

func (r *ProducerRecord) validateHTTP(blobParts map[string]bool) error {
	h := r.HTTP
	bodies := []BodyAccounting{h.Request.Body, h.Response.Body}
	if h.Upgrade != nil {
		bodies = append(bodies, h.Upgrade.ClientToServer, h.Upgrade.ServerToClient)
	}
	segmented := map[string]PartManifest{}
	for _, m := range h.Segments {
		if !ValidPart(m.Part) {
			return fmt.Errorf("segment manifest names unknown part %q", m.Part)
		}
		if _, dup := segmented[m.Part]; dup {
			return fmt.Errorf("segment manifest for %s appears twice", m.Part)
		}
		if err := m.validate(); err != nil {
			return err
		}
		segmented[m.Part] = m
	}
	stage := r.Stage()
	if stage == StageOpen && (len(r.Blobs) > 0 || len(h.Segments) > 0) {
		return errors.New("an open-stage record carries no blobs or segment manifests; its bytes arrive as stream segments")
	}
	if len(h.Segments) > 0 && len(r.Blobs) > 0 {
		return errors.New("a segmented transaction carries its bytes in stream segments, not blobs")
	}
	for _, body := range bodies {
		if body.Retained > body.Received {
			return errors.New("retained bytes cannot exceed received bytes")
		}
		if body.Retained == 0 || stage == StageOpen {
			continue
		}
		if m, ok := segmented[body.Part]; ok {
			if m.Retained() != body.Retained || m.SHA256 != body.SHA256 {
				return fmt.Errorf("segment manifest for %s does not account for its retained bytes", body.Part)
			}
			continue
		}
		if body.Part == "" || !blobParts[body.Part] {
			return fmt.Errorf("retained body bytes require an uploaded %q blob or a segment manifest", body.Part)
		}
	}
	for _, b := range r.Blobs {
		if !bodyHasPart(bodies, b) {
			return fmt.Errorf("blob %s does not match any body accounting", b.Part)
		}
	}
	ci := h.ClientIdentity
	switch ci.Method {
	case MethodDirect:
		if ci.IP != h.Connection.PeerIP {
			return errors.New("direct-edge client identity must equal the observed peer")
		}
	case MethodProxyProtocolV2, MethodTrustedL7Header:
		if !ci.Resolved() || ci.Assertion == "" || ci.Reason != "" {
			return errors.New("a proxy-resolved identity is resolved, names its assertion and has no unresolved reason")
		}
	case MethodNone:
		if ci.Resolution != ResolutionUnresolved || ci.IP != "" || ci.Reason == "" {
			return errors.New("an unresolved identity has no address and states its reason")
		}
	}
	if (ci.Resolution == ResolutionUnresolved) != (ci.Method == MethodNone) {
		return errors.New("only method none is unresolved")
	}
	return nil
}

func bodyHasPart(bodies []BodyAccounting, b BlobRef) bool {
	for _, body := range bodies {
		if body.Part == b.Part && body.Retained == b.Size && body.SHA256 == b.SHA256 {
			return true
		}
	}
	return false
}

// Durability is the custody state of a record.
type Durability struct {
	State          string     `json:"state" schema:"enum=producer_sealed|local_durable"`
	Archive        string     `json:"archive" schema:"enum=local_only|pending|remote_committed|overdue|confirmed_lost"`
	ProducerSealed time.Time  `json:"producer_sealed_at"`
	LocalDurable   *time.Time `json:"local_durable_at,omitempty"`
}

// BodySummary is the non-sensitive accounting of a body (no bytes, no digest).
type BodySummary struct {
	Declared    int64  `json:"declared_length" schema:"min=-1"`
	Received    int64  `json:"received_bytes" schema:"min=0"`
	Forwarded   int64  `json:"forwarded_bytes" schema:"min=0"`
	Retained    int64  `json:"retained_bytes" schema:"min=0"`
	Complete    bool   `json:"complete"`
	Termination string `json:"termination" schema:"maxLength=64"`
}

// SourceSummary describes the network source without disclosing claims.
// peer_ip is always the actual transport peer. client_ip (E02) is the
// qualified client network address, empty when unresolved; for direct
// identity (every E01 record) the two are equal. resolution is direct,
// proxy_protocol_v2, trusted_l7_header or unresolved; clients must treat an
// unknown resolution as unresolved.
type SourceSummary struct {
	Key                    string `json:"key" schema:"maxLength=64"`
	PeerIP                 string `json:"peer_ip" schema:"maxLength=45"`
	Resolution             string `json:"resolution" schema:"enum=direct|proxy_protocol_v2|trusted_l7_header|unresolved"`
	ForwardedClaimsPresent bool   `json:"forwarded_claims_present"`
	ForwardedClaimHeaders  int    `json:"forwarded_claim_headers" schema:"min=0"`
	ClientIP               string `json:"client_ip,omitempty" schema:"maxLength=45"`
	TrustRule              string `json:"trust_rule,omitempty" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	TrustRevision          int    `json:"trust_revision,omitempty" schema:"min=1"`
	UnresolvedReason       string `json:"unresolved_reason,omitempty" schema:"maxLength=64"`
	ListenerKind           string `json:"listener_kind,omitempty" schema:"enum=direct|proxy_v2|l7_trusted"`
}

// HTTPSummary is the projected, secret-free summary of a transaction. Exact
// paths, query values, header values and bodies stay in the raw plane;
// approved route IDs and opaque handles let clients reason about them.
type HTTPSummary struct {
	Method          string        `json:"method" schema:"pattern=^([A-Z]{1,16}|NONSTANDARD)$"`
	Proto           string        `json:"proto" schema:"maxLength=16"`
	Scheme          string        `json:"scheme" schema:"enum=http|https"`
	RouteIDs        []string      `json:"route_ids" schema:"maxItems=32;itemPattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	PathHandle      string        `json:"path_handle,omitempty" schema:"pattern=^mh_[a-z2-7]{26}$"`
	PathDeterminate bool          `json:"path_determinate"`
	Status          int           `json:"status" schema:"min=0;max=999"`
	ResponseOrigin  string        `json:"response_origin" schema:"enum=upstream|sentry"`
	Disposition     string        `json:"disposition" schema:"maxLength=64"`
	UpstreamReached bool          `json:"upstream_attempted"`
	PolicyMatches   []PolicyMatch `json:"policy_matches" schema:"maxItems=64"`
	Request         BodySummary   `json:"request_body"`
	Response        BodySummary   `json:"response_body"`
	Upgraded        bool          `json:"upgraded"`
	TLS             bool          `json:"tls"`
	DurationMS      int64         `json:"duration_ms" schema:"min=0"`
	// E02 additions.
	RequestID      string          `json:"request_id,omitempty" schema:"pattern=^rq_[a-z2-7]{26}$"`
	ALPN           string          `json:"alpn,omitempty" schema:"maxLength=32"`
	Attempts       int             `json:"upstream_attempts,omitempty" schema:"min=0;max=16"`
	BodyInspection *BodyInspection `json:"body_inspection,omitempty"`
	Modifications  []string        `json:"sentry_modifications,omitempty" schema:"maxItems=8;itemMaxLength=64"`
}

// SegmentSummary is the projection of a stream_segment record (no bytes).
type SegmentSummary struct {
	RequestID string `json:"request_id" schema:"pattern=^rq_[a-z2-7]{26}$"`
	Part      string `json:"part" schema:"enum=request_body|response_body|upgrade_client_to_server|upgrade_server_to_client"`
	Index     int    `json:"index" schema:"min=0"`
	Offset    int64  `json:"offset" schema:"min=0"`
	Length    int64  `json:"length" schema:"min=1"`
}

// ConnectionSummary is the projection of a connection record.
type ConnectionSummary struct {
	Outcome      string `json:"outcome" schema:"maxLength=32"`
	ListenerKind string `json:"listener_kind" schema:"enum=direct|proxy_v2|l7_trusted"`
	TLSOutcome   string `json:"tls_outcome,omitempty" schema:"enum=completed|failed|not_attempted"`
	TLSError     string `json:"tls_error,omitempty" schema:"maxLength=128"`
	ProxyOutcome string `json:"proxy_outcome,omitempty" schema:"maxLength=32"`
	BytesRead    int64  `json:"bytes_read" schema:"min=0"`
}

// Observation is the platform's projected view of one committed record. It
// is safe for any principal holding projected-read on the target.
type Observation struct {
	Format        string           `json:"format" schema:"enum=drost.sentry.observation.v1"`
	EvidenceID    string           `json:"evidence_id" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	Identity      EvidenceIdentity `json:"identity"`
	Kind          string           `json:"kind" schema:"enum=http_transaction|capture_gap|stream_segment|connection"`
	Target        string           `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	ObservedAt    time.Time        `json:"observed_at"`
	CompletedAt   time.Time        `json:"completed_at"`
	Durability    Durability       `json:"durability"`
	Completeness  Completeness     `json:"completeness"`
	CapturePolicy CapturePolicyRef `json:"capture_policy"`
	Source        *SourceSummary   `json:"source,omitempty"`
	HTTP          *HTTPSummary     `json:"http,omitempty"`
	Gap           *CaptureGap      `json:"gap,omitempty"`
	Probe         bool             `json:"verification_probe"`
	JournalSeq    uint64           `json:"journal_sequence"`
	// E02 additions: the transaction stage (absent means final), the
	// segment or connection projection, and the record's producer format.
	Stage      string             `json:"stage,omitempty" schema:"enum=open|final|abandoned"`
	Segment    *SegmentSummary    `json:"segment,omitempty"`
	Connection *ConnectionSummary `json:"connection,omitempty"`
}

// RawEvidence is the full decrypted record returned only to principals with
// the raw-read capability. Every access is audited.
type RawEvidence struct {
	Format      string         `json:"format" schema:"enum=drost.sentry.raw-evidence.v1"`
	EvidenceID  string         `json:"evidence_id" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	Record      ProducerRecord `json:"record"`
	Durability  Durability     `json:"durability"`
	Verified    bool           `json:"verified"`
	AccessAudit string         `json:"access_audit_id" schema:"maxLength=64"`
	BodyURLs    []BodyURL      `json:"body_urls" schema:"maxItems=4"`
}

// BodyURL tells a raw reader where to stream one decrypted blob.
type BodyURL struct {
	Part string `json:"part" schema:"maxLength=64"`
	Path string `json:"path" schema:"maxLength=256"`
	Size int64  `json:"size" schema:"min=0"`
}
