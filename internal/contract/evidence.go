package contract

import (
	"errors"
	"fmt"
	"time"
)

// Record and document format identifiers. A format string names an exact
// schema version; readers reject formats they do not know instead of
// guessing.
const (
	FormatProducerRecord = "drost.sentry.producer-record.v1"
	FormatObservation    = "drost.sentry.observation.v1"
	FormatRawEvidence    = "drost.sentry.raw-evidence.v1"
)

// Record kinds.
const (
	KindHTTPTransaction = "http_transaction"
	KindCaptureGap      = "capture_gap"
)

// Durability states. E01 has no remote archive: every committed record is
// local_durable with archive state local_only. Future versions add archive
// states (pending, remote_committed, overdue, confirmed_lost); clients must
// treat unknown archive states as not remotely committed.
const (
	DurabilityProducerSealed = "producer_sealed"
	DurabilityLocalDurable   = "local_durable"
	ArchiveLocalOnly         = "local_only"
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
	Termination string `json:"termination" schema:"enum=eof|no_body|client_aborted|client_idle_timeout|upstream_prefix_then_drained|drain_time_limit|drain_byte_limit|not_received_early_block|early_block_bounded_drain|upstream_error|client_write_error|capture_write_failed|connection_upgraded"`
	Part        string `json:"part,omitempty" schema:"enum=request_body|response_body|upgrade_client_to_server|upgrade_server_to_client"`
}

// TLSInfo is the locally observed TLS state of the client connection.
type TLSInfo struct {
	Version           string `json:"version" schema:"maxLength=16"`
	CipherSuite       string `json:"cipher_suite" schema:"maxLength=64"`
	ServerName        string `json:"server_name,omitempty" schema:"maxLength=255"`
	NegotiatedALPN    string `json:"negotiated_alpn,omitempty" schema:"maxLength=32"`
	ClientCertPresent bool   `json:"client_certificate_present"`
	Observed          string `json:"observed" schema:"enum=local"`
}

// Connection is the actual transport peer and listener. The peer is what the
// socket reported; it is never replaced by a forwarded claim.
type Connection struct {
	ConnectionID string   `json:"connection_id" schema:"pattern=^[a-z2-7]{26}$"`
	PeerAddress  string   `json:"peer_address" schema:"maxLength=64"`
	PeerIP       string   `json:"peer_ip" schema:"maxLength=45"`
	PeerPort     string   `json:"peer_port" schema:"maxLength=5"`
	LocalAddress string   `json:"local_address" schema:"maxLength=64"`
	TLS          *TLSInfo `json:"tls,omitempty"`
}

// ClientIdentity is the resolved network client. In the E01 direct-edge
// profile the only method is "direct": the socket peer. Forwarded headers are
// recorded as untrusted claims and never change this resolution.
type ClientIdentity struct {
	Method    string `json:"method" schema:"enum=direct"`
	TrustRule string `json:"trust_rule" schema:"enum=direct-edge-v1"`
	IP        string `json:"ip" schema:"maxLength=45"`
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
}

// UpstreamAttempt records whether and how the gateway contacted the upstream.
type UpstreamAttempt struct {
	Attempted bool   `json:"attempted"`
	Address   string `json:"address,omitempty" schema:"maxLength=255"`
	Error     string `json:"error,omitempty" schema:"maxLength=256"`
}

// Upgrade records bytes relayed after a protocol switch (101).
type Upgrade struct {
	Protocol       string         `json:"protocol" schema:"maxLength=64"`
	ClientToServer BodyAccounting `json:"client_to_server"`
	ServerToClient BodyAccounting `json:"server_to_client"`
}

// PolicyDecision is the gateway's local policy evaluation for one request.
type PolicyDecision struct {
	PolicySetRevision uint64        `json:"policy_set_revision"`
	Evaluated         bool          `json:"evaluated"`
	Matches           []PolicyMatch `json:"matches,omitempty" schema:"maxItems=64"`
	Disposition       string        `json:"disposition" schema:"enum=forwarded|denied|verification_probe|capture_unavailable_rejected|upstream_error"`
	Canonicalization  string        `json:"canonicalization" schema:"enum=drost.sentry.http-canon.v1"`
	PathDeterminate   bool          `json:"path_determinate"`
	QueryDeterminate  bool          `json:"query_determinate"`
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
// forwarded upstream and never feed detection.
type Probe struct {
	ProbeID  string `json:"probe_id" schema:"pattern=^pb_[a-z2-7]{26}$"`
	Expected string `json:"expected" schema:"enum=deny|pass"`
}

// HTTPTransaction is the semantic HTTP evidence for one request/response.
type HTTPTransaction struct {
	Connection      Connection          `json:"connection"`
	ClientIdentity  ClientIdentity      `json:"client_identity"`
	ForwardedClaims map[string][]string `json:"forwarded_claims,omitempty" schema:"maxProperties=16"`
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
	Reason            string    `json:"reason" schema:"enum=spool_capacity|spool_write_error|abandoned_in_flight"`
	FirstAt           time.Time `json:"first_at"`
	LastAt            time.Time `json:"last_at"`
	Requests          int64     `json:"requests" schema:"min=0"`
	ForwardedRequests int64     `json:"forwarded_requests" schema:"min=0"`
	RejectedRequests  int64     `json:"rejected_requests" schema:"min=0"`
}

// CapturePolicyRef identifies the capture configuration in force.
type CapturePolicyRef struct {
	Profile       string `json:"profile" schema:"enum=semantic_full"`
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
type ProducerRecord struct {
	Format        string           `json:"format" schema:"enum=drost.sentry.producer-record.v1"`
	Identity      EvidenceIdentity `json:"identity"`
	Kind          string           `json:"kind" schema:"enum=http_transaction|capture_gap"`
	CapturePolicy CapturePolicyRef `json:"capture_policy"`
	ObservedAt    time.Time        `json:"observed_at"`
	CompletedAt   time.Time        `json:"completed_at"`
	SealedAt      time.Time        `json:"sealed_at"`
	Completeness  Completeness     `json:"completeness"`
	HTTP          *HTTPTransaction `json:"http,omitempty"`
	Gap           *CaptureGap      `json:"gap,omitempty"`
	Blobs         []BlobRef        `json:"blobs" schema:"maxItems=4"`
}

// Validate performs semantic checks beyond the schema.
func (r *ProducerRecord) Validate() error {
	if err := r.Identity.Validate(); err != nil {
		return err
	}
	if r.CompletedAt.Before(r.ObservedAt) || r.SealedAt.Before(r.CompletedAt) {
		return errors.New("timestamps must satisfy observed_at <= completed_at <= sealed_at")
	}
	switch r.Kind {
	case KindHTTPTransaction:
		if r.HTTP == nil || r.Gap != nil {
			return errors.New("http_transaction records carry exactly the http section")
		}
	case KindCaptureGap:
		if r.Gap == nil || r.HTTP != nil || len(r.Blobs) != 0 {
			return errors.New("capture_gap records carry only the gap section and no blobs")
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
		bodies := []BodyAccounting{r.HTTP.Request.Body, r.HTTP.Response.Body}
		if r.HTTP.Upgrade != nil {
			bodies = append(bodies, r.HTTP.Upgrade.ClientToServer, r.HTTP.Upgrade.ServerToClient)
		}
		for _, body := range bodies {
			if body.Retained > body.Received {
				return errors.New("retained bytes cannot exceed received bytes")
			}
			if body.Retained > 0 {
				if body.Part == "" || !seen[body.Part] {
					return fmt.Errorf("retained body bytes require an uploaded %q blob", body.Part)
				}
			}
		}
		for _, b := range r.Blobs {
			if !bodyHasPart(bodies, b) {
				return fmt.Errorf("blob %s does not match any body accounting", b.Part)
			}
		}
		if r.HTTP.ClientIdentity.IP != r.HTTP.Connection.PeerIP {
			return errors.New("direct-edge client identity must equal the observed peer")
		}
	}
	if (r.Completeness.Status == CompletenessComplete) != (len(r.Completeness.Reasons) == 0) {
		return errors.New("complete records have no incompleteness reasons and incomplete records have at least one")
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
	Archive        string     `json:"archive" schema:"enum=local_only"`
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
type SourceSummary struct {
	Key                    string `json:"key" schema:"maxLength=64"`
	PeerIP                 string `json:"peer_ip" schema:"maxLength=45"`
	Resolution             string `json:"resolution" schema:"enum=direct"`
	ForwardedClaimsPresent bool   `json:"forwarded_claims_present"`
	ForwardedClaimHeaders  int    `json:"forwarded_claim_headers" schema:"min=0"`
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
}

// Observation is the platform's projected view of one committed record. It
// is safe for any principal holding projected-read on the target.
type Observation struct {
	Format        string           `json:"format" schema:"enum=drost.sentry.observation.v1"`
	EvidenceID    string           `json:"evidence_id" schema:"pattern=^ev1_[0-9a-f]{32}$"`
	Identity      EvidenceIdentity `json:"identity"`
	Kind          string           `json:"kind" schema:"enum=http_transaction|capture_gap"`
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
