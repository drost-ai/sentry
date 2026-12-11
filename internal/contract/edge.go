package contract

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// This file holds the producer-record v2 sections introduced by E02 (see
// docs/e02-edge-contract.md): upstream attempts and backend provenance, body
// inspection outcomes, live stream segments and their manifests, and
// transport connection records.

// Attempt connection outcomes.
const (
	AttemptDialed       = "dialed"
	AttemptReused       = "reused"
	AttemptDialFailed   = "dial_failed"
	AttemptTLSFailed    = "tls_failed"
	AttemptNotConnected = "not_connected"
)

// Ingress receipt states.
const (
	ReceiptVerified    = "verified"
	ReceiptInvalid     = "invalid"
	ReceiptReplayed    = "replayed"
	ReceiptMissing     = "missing"
	ReceiptNotExpected = "not_expected"
)

// AttemptRecord is one observed upstream attempt. A dial, a written request
// and a received response are separate facts; none implies that the
// application, a pod or a process handled anything.
type AttemptRecord struct {
	Attempt          int               `json:"attempt" schema:"min=1;max=16"`
	EndpointID       string            `json:"endpoint_id,omitempty" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	SnapshotRevision int               `json:"snapshot_revision,omitempty" schema:"min=1"`
	Address          string            `json:"address" schema:"maxLength=255"`
	Connection       string            `json:"connection" schema:"enum=dialed|reused|dial_failed|tls_failed|not_connected"`
	RemoteAddress    string            `json:"remote_address,omitempty" schema:"maxLength=64"`
	RequestWritten   bool              `json:"request_written"`
	ResponseStatus   int               `json:"response_status,omitempty" schema:"min=100;max=999"`
	Error            string            `json:"error,omitempty" schema:"maxLength=256"`
	RetryReason      string            `json:"retry_reason,omitempty" schema:"enum=dial_failed|transport_retry"`
	Assertions       map[string]string `json:"endpoint_assertions,omitempty" schema:"maxProperties=8;itemMaxLength=128"`
	SnapshotStale    bool              `json:"snapshot_stale,omitempty"`
	IngressReceipt   *IngressReceipt   `json:"ingress_receipt,omitempty"`
	StartedAt        time.Time         `json:"started_at"`
}

// IngressReceipt is what a retained ingress asserted about its own backend
// selection for one request attempt, authenticated with the ingress receipt
// key. A verified receipt is an authenticated assertion of the ingress, not
// an observation of application processing.
type IngressReceipt struct {
	State      string            `json:"state" schema:"enum=verified|invalid|replayed|missing|not_expected"`
	ReceiptID  string            `json:"receipt_id,omitempty" schema:"maxLength=64"`
	Backend    string            `json:"backend,omitempty" schema:"maxLength=128"`
	Assertions map[string]string `json:"assertions,omitempty" schema:"maxProperties=8;itemMaxLength=128"`
	Reason     string            `json:"reason,omitempty" schema:"maxLength=128"`
}

// Body inspection outcomes and reasons (docs/e02-edge-contract.md 4.2).
const (
	InspectMatch         = "match"
	InspectNoMatch       = "no_match"
	InspectIndeterminate = "indeterminate"

	InspectOverBudget          = "over_budget"
	InspectBodyIncomplete      = "body_incomplete"
	InspectEncodingUnsupported = "encoding_unsupported"
	InspectInvalidUTF8         = "invalid_utf8"
	InspectPartInvalidUTF8     = "part_invalid_utf8"
	InspectMalformedMultipart  = "malformed_multipart"
	InspectMalformedJSON       = "malformed_json"
	InspectDuplicateJSONKey    = "duplicate_json_key"
	InspectJSONTooDeep         = "json_too_deep"
	InspectJSONTooWide         = "json_too_wide"
	InspectMalformedForm       = "malformed_form"
	// InspectUnexpectedContentType: the body is in an encoding that the
	// clause's conditions on fields have no group for, or its content type
	// cannot be told (given twice, or unparsable).
	InspectUnexpectedContentType = "unexpected_content_type"
	InspectResourcesExhausted    = "inspection_resources_exhausted"
	InspectNotInspected          = "not_inspected"

	// Why inspection stopped reading the body.
	InspectStopEnd       = "end_of_body"
	InspectStopLimit     = "limit_reached"
	InspectStopDeadline  = "deadline"
	InspectStopAborted   = "client_aborted"
	InspectStopResources = "resources_exhausted"
	InspectStopNotRead   = "not_read"

	// BodyMatcherVersion names the matching semantics of a compiled body
	// clause of literals and a pattern over the inspected prefix (package
	// bodymatch).
	BodyMatcherVersion = "drost.sentry.body-matcher.v1"
	// BodyMatcherVersionV2 is BodyMatcherVersion's semantics and, with
	// them, conditions on named fields of multipart, JSON and form bodies:
	// a multipart body is read strictly, and a clause of such conditions
	// alone is decided on a body longer than the inspected prefix as the
	// body arrives. A clause that has such conditions is compiled as v2,
	// so that a gateway from before them refuses it and does not enforce
	// what is left of it.
	BodyMatcherVersionV2 = "drost.sentry.body-matcher.v2"

	// RepresentationPayloadBytes is the only body representation in E02.
	RepresentationPayloadBytes = "payload_bytes.v1"
	// InspectModePreForward is the only inspection mode in E02.
	InspectModePreForward = "pre_forward"
)

// BodyInspection records pre-forward inspection of one request body. It
// limits decision work only: full capture records every received byte.
type BodyInspection struct {
	Mode           string                `json:"mode" schema:"enum=pre_forward"`
	Representation string                `json:"representation" schema:"enum=payload_bytes.v1"`
	Matcher        string                `json:"matcher" schema:"enum=drost.sentry.body-matcher.v1|drost.sentry.body-matcher.v2"`
	InspectedBytes int64                 `json:"inspected_bytes" schema:"min=0"`
	LimitBytes     int64                 `json:"limit_bytes" schema:"min=0"`
	BodyComplete   bool                  `json:"body_complete_within_limit"`
	StopReason     string                `json:"stop_reason" schema:"enum=end_of_body|limit_reached|deadline|client_aborted|resources_exhausted|not_read"`
	WaitMS         int64                 `json:"wait_ms" schema:"min=0"`
	DecidedAt      time.Time             `json:"decided_at"`
	Results        []BodyInspectionMatch `json:"results" schema:"maxItems=64"`
}

// BodyInspectionMatch is one body policy's outcome.
type BodyInspectionMatch struct {
	PolicyID string `json:"policy_id" schema:"pattern=^po_[a-z2-7]{26}$"`
	Revision int    `json:"revision" schema:"min=1"`
	Outcome  string `json:"outcome" schema:"enum=match|no_match|indeterminate"`
	Reason   string `json:"reason,omitempty" schema:"enum=over_budget|body_incomplete|encoding_unsupported|invalid_utf8|part_invalid_utf8|malformed_multipart|malformed_json|duplicate_json_key|json_too_deep|json_too_wide|malformed_form|unexpected_content_type|inspection_resources_exhausted|not_inspected"`
	Applied  string `json:"applied" schema:"enum=denied|would_deny|passed|indeterminate_denied|indeterminate_passed|exempted|would_exempt|not_exempted|not_decided"`
	// Streamed: the outcome was reached on the body as it arrived, beyond
	// the inspected prefix. A request denied this way had begun to be
	// forwarded; the part that decided it was not.
	Streamed bool `json:"streamed,omitempty"`
}

// KnownBodyMatcher reports whether this build implements a body matcher
// version.
func KnownBodyMatcher(version string) bool {
	return version == BodyMatcherVersion || version == BodyMatcherVersionV2
}

// StreamSegment is one immutable, sealed byte range of one part of a live
// transaction. Its bytes are the record's single blob.
type StreamSegment struct {
	RequestID   string    `json:"request_id" schema:"pattern=^rq_[a-z2-7]{26}$"`
	Part        string    `json:"part" schema:"enum=request_body|response_body|upgrade_client_to_server|upgrade_server_to_client"`
	Index       int       `json:"index" schema:"min=0"`
	Offset      int64     `json:"offset" schema:"min=0"`
	Length      int64     `json:"length" schema:"min=1"`
	SHA256      string    `json:"sha256" schema:"pattern=^[0-9a-f]{64}$"`
	OpenRecord  uint64    `json:"open_record_sequence" schema:"min=1"`
	FirstByteAt time.Time `json:"first_byte_at"`
}

func (s *StreamSegment) validate(blobs []BlobRef) error {
	if len(blobs) != 1 || blobs[0].Part != s.Part || blobs[0].Size != s.Length || blobs[0].SHA256 != s.SHA256 {
		return errors.New("a stream segment carries exactly one blob: its own part, length and digest")
	}
	return nil
}

// MaxSegmentBytes bounds one stream segment.
const MaxSegmentBytes = 1 << 20

// SegmentRef binds one committed segment into a final manifest. Sequence is
// the segment record's sequence in the same producer epoch.
type SegmentRef struct {
	Sequence uint64 `json:"sequence" schema:"min=1"`
	Index    int    `json:"index" schema:"min=0"`
	Offset   int64  `json:"offset" schema:"min=0"`
	Length   int64  `json:"length" schema:"min=1"`
	SHA256   string `json:"sha256" schema:"pattern=^[0-9a-f]{64}$"`
}

// ByteRange is a half-open [offset, offset+length) range.
type ByteRange struct {
	Offset int64 `json:"offset" schema:"min=0"`
	Length int64 `json:"length" schema:"min=1"`
}

// PartManifest lists every segment of one part, the ranges that were never
// retained, and the digest of the part's retained bytes in order.
type PartManifest struct {
	Part     string       `json:"part" schema:"enum=request_body|response_body|upgrade_client_to_server|upgrade_server_to_client"`
	Segments []SegmentRef `json:"segments" schema:"maxItems=100000"`
	Gaps     []ByteRange  `json:"gaps,omitempty" schema:"maxItems=1024"`
	SHA256   string       `json:"sha256" schema:"pattern=^[0-9a-f]{64}$"`
}

// Retained is the number of bytes the manifest's segments hold.
func (m PartManifest) Retained() int64 {
	var n int64
	for _, s := range m.Segments {
		n += s.Length
	}
	return n
}

func (m PartManifest) validate() error {
	next, gap := int64(0), 0
	for i, s := range m.Segments {
		if s.Index != i {
			return fmt.Errorf("segment manifest for %s is not in index order", m.Part)
		}
		for gap < len(m.Gaps) && m.Gaps[gap].Offset == next {
			next += m.Gaps[gap].Length
			gap++
		}
		if s.Offset != next {
			return fmt.Errorf("segment %d of %s starts at %d, not %d", i, m.Part, s.Offset, next)
		}
		next += s.Length
	}
	for ; gap < len(m.Gaps); gap++ {
		if m.Gaps[gap].Offset != next {
			return fmt.Errorf("gap in %s is not contiguous", m.Part)
		}
		next += m.Gaps[gap].Length
	}
	return nil
}

// Connection record outcomes.
const (
	ConnHandshakeFailed  = "tls_handshake_failed"
	ConnNotTLS           = "not_tls"
	ConnProxyInvalid     = "proxy_header_invalid"
	ConnSenderNotAllowed = "sender_not_allowed"
	// ConnNoRequest: nothing was sent after connection setup.
	ConnNoRequest = "no_request"
	// ConnNoRequestParsed: application bytes arrived but no request reached
	// a handler (rejected by the parser, incomplete, or timed out).
	ConnNoRequestParsed = "no_request_parsed"
	ConnProtocolRefused = "protocol_refused"
)

// TLSHandshake is the outcome of a TLS handshake as the listener saw it.
type TLSHandshake struct {
	Outcome            string   `json:"outcome" schema:"enum=completed|failed|not_attempted"`
	Error              string   `json:"error,omitempty" schema:"maxLength=128"`
	Version            string   `json:"version,omitempty" schema:"maxLength=16"`
	CipherSuite        string   `json:"cipher_suite,omitempty" schema:"maxLength=64"`
	ServerName         string   `json:"server_name,omitempty" schema:"maxLength=255"`
	OfferedALPN        []string `json:"offered_alpn,omitempty" schema:"maxItems=16;itemMaxLength=32"`
	NegotiatedALPN     string   `json:"negotiated_alpn,omitempty" schema:"maxLength=32"`
	ClientCertPresent  bool     `json:"client_certificate_present"`
	ClientCertVerified bool     `json:"client_certificate_verified"`
}

// ConnectionRecord describes a transport connection that produced no HTTP
// transaction: a refused sender, a rejected PROXY header, a failed TLS
// handshake, or bytes the HTTP parser rejected before any handler ran. It
// carries metadata only, never payload bytes.
type ConnectionRecord struct {
	ConnectionID   string         `json:"connection_id" schema:"pattern=^[a-z2-7]{26}$"`
	Listener       ListenerInfo   `json:"listener"`
	PeerAddress    string         `json:"peer_address" schema:"maxLength=64"`
	PeerIP         string         `json:"peer_ip" schema:"maxLength=45"`
	LocalAddress   string         `json:"local_address" schema:"maxLength=64"`
	Proxy          *ProxyHeader   `json:"proxy,omitempty"`
	ClientIdentity ClientIdentity `json:"client_identity"`
	TLS            *TLSHandshake  `json:"tls,omitempty"`
	Outcome        string         `json:"outcome" schema:"enum=tls_handshake_failed|not_tls|proxy_header_invalid|sender_not_allowed|no_request|no_request_parsed|protocol_refused"`
	BytesRead      int64          `json:"bytes_read" schema:"min=0"`
	BytesWritten   int64          `json:"bytes_written" schema:"min=0"`
	Requests       int            `json:"http_requests" schema:"min=0"`
	AcceptedAt     time.Time      `json:"accepted_at"`
	ClosedAt       time.Time      `json:"closed_at"`
}

func (c *ConnectionRecord) validate() error {
	if c.ClosedAt.Before(c.AcceptedAt) {
		return errors.New("a connection closes after it was accepted")
	}
	if c.Requests != 0 {
		return errors.New("connection records describe connections without HTTP transactions")
	}
	return nil
}

// FormatEndpointSnapshot identifies an immutable upstream endpoint snapshot
// (E02 EC-06). Today a static file supplies it; a later Kubernetes adapter
// (EndpointSlice) would supply the same document. A snapshot is a set of
// addresses with asserted metadata: it is routing intent, not an
// observation that any pod or process handled a request.
const FormatEndpointSnapshot = "drost.sentry.endpoint-snapshot.v1"

// EndpointSnapshot is one revision of a target's upstream endpoints.
type EndpointSnapshot struct {
	Format      string     `json:"format" schema:"enum=drost.sentry.endpoint-snapshot.v1"`
	Target      string     `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Revision    int        `json:"revision" schema:"min=1"`
	Source      string     `json:"source" schema:"enum=static"`
	GeneratedAt time.Time  `json:"generated_at"`
	MaxAgeSec   int        `json:"max_age_seconds,omitempty" schema:"min=0;max=604800"`
	Endpoints   []Endpoint `json:"endpoints" schema:"minItems=1;maxItems=64"`
}

// Endpoint is one upstream address. Assertions are the snapshot source's
// claims (for example pod_uid, node, zone).
type Endpoint struct {
	ID         string            `json:"id" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Address    string            `json:"address" schema:"maxLength=255"`
	Ready      bool              `json:"ready"`
	Assertions map[string]string `json:"assertions,omitempty" schema:"maxProperties=8;itemMaxLength=128"`
}

// Validate checks identifiers, addresses and assertions.
func (s *EndpointSnapshot) Validate() error {
	ids, addrs := map[string]bool{}, map[string]bool{}
	ready := 0
	for _, e := range s.Endpoints {
		if ids[e.ID] || addrs[e.Address] {
			return fmt.Errorf("endpoint %s or its address is listed twice", e.ID)
		}
		ids[e.ID], addrs[e.Address] = true, true
		if _, _, err := splitHostPort(e.Address); err != nil {
			return fmt.Errorf("endpoint %s address: %v", e.ID, err)
		}
		for k := range e.Assertions {
			if !ValidName(strings.ReplaceAll(k, "_", "-")) {
				return fmt.Errorf("endpoint %s assertion name %q is not permitted", e.ID, k)
			}
		}
		if e.Ready {
			ready++
		}
	}
	if ready == 0 {
		return errors.New("an endpoint snapshot needs at least one ready endpoint")
	}
	return nil
}

func splitHostPort(a string) (string, string, error) {
	host, port, err := net.SplitHostPort(a)
	if err != nil || host == "" || port == "" {
		return "", "", errors.New("must be host:port")
	}
	return host, port, nil
}

// FormatTransaction identifies the projected transaction manifest.
const FormatTransaction = "drost.sentry.transaction.v1"

// TransactionSegment is one committed segment in a transaction view.
type TransactionSegment struct {
	EvidenceID string `json:"evidence_id" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	Index      int    `json:"index" schema:"min=0"`
	Offset     int64  `json:"offset" schema:"min=0"`
	Length     int64  `json:"length" schema:"min=1"`
}

// TransactionPart is one part's committed bytes. contiguous_bytes is the
// prefix readable without a gap.
type TransactionPart struct {
	Part            string               `json:"part" schema:"enum=request_body|response_body|upgrade_client_to_server|upgrade_server_to_client"`
	CommittedBytes  int64                `json:"committed_bytes" schema:"min=0"`
	ContiguousBytes int64                `json:"contiguous_bytes" schema:"min=0"`
	Segments        []TransactionSegment `json:"segments" schema:"maxItems=100000"`
	Gaps            []ByteRange          `json:"gaps,omitempty" schema:"maxItems=1024"`
}

// TransactionView is the projected manifest of one transaction (no bytes).
// state is open, final or abandoned; a final record of an E01-style short
// transaction has no segments (its bytes are the final record's blobs).
type TransactionView struct {
	Format          string            `json:"format" schema:"enum=drost.sentry.transaction.v1"`
	RequestID       string            `json:"request_id" schema:"pattern=^rq_[a-z2-7]{26}$"`
	Target          string            `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	State           string            `json:"state" schema:"enum=open|final|abandoned"`
	OpenEvidenceID  string            `json:"open_evidence_id,omitempty" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	FinalEvidenceID string            `json:"final_evidence_id,omitempty" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	ObservedAt      time.Time         `json:"observed_at"`
	OpenDurableAt   *time.Time        `json:"open_durable_at,omitempty"`
	FinalizedAt     *time.Time        `json:"finalized_at,omitempty"`
	Parts           []TransactionPart `json:"parts" schema:"maxItems=4"`
	Archive         string            `json:"archive" schema:"enum=local_only|pending|remote_committed|overdue|confirmed_lost"`
}
