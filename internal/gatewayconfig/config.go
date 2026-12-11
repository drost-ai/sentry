// Package gatewayconfig defines the configuration shared by the installer
// and the gateway without linking capture or credential-handling code.
package gatewayconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/tlsfiles"
)

// ActivationObserving forwards with aggregate sizing observation only.
const ActivationObserving = "observing"

// Capture modes for active gateways. Empty or "full" captures every HTTP
// transaction to the spool; "hit_only" (Shield Mode) evaluates policies,
// custom detection rules and built-in attack detectors in memory and spools
// only matched requests, probes and refusals.
const (
	CaptureModeFull    = "full"
	CaptureModeHitOnly = "hit_only"
)

type TLSConfig = tlsfiles.Config

// Gateway configuration formats. v1 (E01) has one direct listener given by
// listen/tls. v2 (E02) lists typed listeners (direct, restricted PROXY v2,
// trusted L7) and the gateway's client-identity trust rule.
const (
	ConfigFormat   = "drost.sentry.gateway-config.v1"
	ConfigFormatV2 = "drost.sentry.gateway-config.v2"
)

// ValidateShapeExcludeSources checks shape_exclude_sources: at most 64 IPv4
// addresses or prefixes, none broader than a source clause may be.
func (c *Config) ValidateShapeExcludeSources() error {
	if len(c.ShapeExcludeSources) > 64 {
		return errors.New("shape_exclude_sources: at most 64 sources")
	}
	for _, source := range c.ShapeExcludeSources {
		if _, err := contract.ParseSourcePrefix(source); err != nil {
			return fmt.Errorf("shape_exclude_sources: %w", err)
		}
	}
	return nil
}

// Config is the gateway configuration. Relative paths resolve against the
// configuration file's directory.
type Config struct {
	Format               string `json:"format"`
	Installation         string `json:"installation"`
	Target               string `json:"target"`
	Producer             string `json:"producer"`
	Listen               string `json:"listen"`
	Upstream             string `json:"upstream"`
	PlatformURL          string `json:"platform_url"`
	StateDir             string `json:"state_dir"`
	SpoolKeyFile         string `json:"spool_key_file"`
	ProducerTokenFile    string `json:"producer_token_file"`
	ExecutorTokenFile    string `json:"executor_token_file,omitempty"`
	ProbeKeyFile         string `json:"probe_key_file,omitempty"`
	CaptureFailurePolicy string `json:"capture_failure_policy"`
	CaptureMode          string `json:"capture_mode,omitempty"`
	// ShapeExcludeSources are client addresses or prefixes whose requests are
	// left out of the route shapes a hit_only gateway reports: the addresses
	// of authorised testers, whose traffic is not what the application's
	// users send. It applies where the gateway knows the client's address
	// (a direct listener, or an l7_trusted one).
	ShapeExcludeSources []string   `json:"shape_exclude_sources,omitempty"`
	TLS                 *TLSConfig `json:"tls,omitempty"`
	TrustedProxies      []string   `json:"trusted_proxies,omitempty"`
	AllowNonLoopback    bool       `json:"allow_non_loopback_listen,omitempty"`
	AllowNonLoopbackUp  bool       `json:"allow_non_loopback_upstream,omitempty"`
	Limits              Limits     `json:"limits"`
	// v2 only.
	Listeners []ListenerConfig `json:"listeners,omitempty"`
	Trust     *TrustConfig     `json:"trust,omitempty"`
	// TLSChannelBinding includes a scoped TLS 1.3 channel commitment in v2
	// HTTP capture evidence. Enable only with a platform that supports it.
	TLSChannelBinding bool `json:"tls_channel_binding,omitempty"`
	// UpstreamTLS verifies an https upstream (never disabled).
	UpstreamTLS *UpstreamTLS `json:"upstream_tls,omitempty"`
	// UpstreamAltSvc is strip (default: an upstream Alt-Svc header is
	// removed and the removal recorded, so the upstream cannot advertise a
	// path around the gateway) or pass.
	UpstreamAltSvc string `json:"upstream_alt_svc,omitempty"`
	// EndpointsFile (v2) is an endpoint snapshot (drost.sentry.endpoint-
	// snapshot.v1): the gateway sends each request to its ready endpoints
	// in rotation, keeping the upstream URL's scheme. MaxAttempts bounds
	// attempts per request (default 2 with a snapshot, else 1); only an
	// attempt that failed to dial, with no request byte written, is retried.
	EndpointsFile   string                `json:"endpoints_file,omitempty"`
	MaxAttempts     int                   `json:"max_attempts,omitempty"`
	IngressReceipts *IngressReceiptConfig `json:"ingress_receipts,omitempty"`
	// Live (v2) publishes open transactions incrementally: an open-stage
	// record after after_ms (default 250), then sealed segments of
	// segment_bytes (default 65536, at most 1 MiB) or every
	// segment_interval_ms (default 500), then the final record. Enabled by
	// default on v2; disabled: true keeps one record per transaction.
	Live *LiveSettings `json:"live,omitempty"`
	// Diagnostics are opt-in measurement outputs.
	Diagnostics *Diagnostics `json:"diagnostics,omitempty"`
	// Delivery bounds batched delivery to the platform (E03); absent
	// fields take the defaults (docs/e03-custody-contract.md section 4.3).
	Delivery *DeliverySettings `json:"delivery,omitempty"`

	Activation  string             `json:"activation,omitempty"`
	Observation *ObservationConfig `json:"observation,omitempty"`

	dir string
}

// ValidateObservation checks capture posture and aggregate output settings.
func (c *Config) ValidateObservation() error {
	switch c.Activation {
	case "", "active":
		if c.Observation != nil {
			return errors.New("observation settings require activation observing")
		}
	case ActivationObserving:
		if c.TLSChannelBinding {
			return errors.New("activation observing cannot enable TLS channel binding capture")
		}
		if c.Observation == nil || c.Observation.ReportDir == "" {
			return errors.New("activation observing requires observation.report_dir")
		}
		if c.Observation.RouteID != "" && !contract.ValidName(c.Observation.RouteID) {
			return errors.New("observation.route_id must match the name grammar")
		}
		if c.CaptureFailurePolicy != contract.CaptureAvailabilityPreferred {
			return errors.New("activation observing requires availability_preferred")
		}
		if c.Diagnostics != nil && (c.Diagnostics.DeliveryTrace || c.Diagnostics.QualificationPeaks) {
			return errors.New("activation observing cannot enable capture diagnostics")
		}
	default:
		return errors.New("activation must be active or observing")
	}
	return nil
}

// DeliverySettings bound the producer's batched delivery. serial forces one
// record at a time (comparison runs only).
type DeliverySettings struct {
	MaxInFlightUploads int   `json:"max_in_flight_uploads,omitempty"`
	MaxInFlightBytes   int64 `json:"max_in_flight_bytes,omitempty"`
	MaxBatchRecords    int   `json:"max_batch_records,omitempty"`
	MaxWindowRecords   int   `json:"max_window_records,omitempty"`
	Serial             bool  `json:"serial,omitempty"`
}

// Diagnostics: delivery_trace appends one line per delivered record to
// delivery-trace.jsonl in the state directory (owner-only): its sequence,
// evidence ID, kind, sizes and stage timestamps, never evidence content.
type Diagnostics struct {
	QualificationPeaks bool `json:"qualification_peaks,omitempty"`
	DeliveryTrace      bool `json:"delivery_trace,omitempty"`
}

// ListenerConfig is one v2 listener. allowed_senders (proxy_v2) and
// trusted_proxies (l7_trusted) are CIDR prefixes; an l7_trusted listener
// also authenticates the proxy with the token in origin_auth_token_file.
type ListenerConfig struct {
	ID                   string     `json:"id"`
	Kind                 string     `json:"kind"`
	Listen               string     `json:"listen"`
	TLS                  *TLSConfig `json:"tls,omitempty"`
	AllowedSenders       []string   `json:"allowed_senders,omitempty"`
	TrustedProxies       []string   `json:"trusted_proxies,omitempty"`
	OriginAuthTokenFile  string     `json:"origin_auth_token_file,omitempty"`
	ProxyHeaderTimeoutMS int        `json:"proxy_header_timeout_ms,omitempty"`
	MaxProxyHeaderBytes  int        `json:"max_proxy_header_bytes,omitempty"`
	HandshakeTimeoutMS   int        `json:"handshake_timeout_ms,omitempty"`
}

// LiveSettings configures live publication. Segments start at
// segment_bytes and double with each cut up to max_segment_bytes (default
// and ceiling 1 MiB).
type LiveSettings struct {
	Disabled          bool  `json:"disabled,omitempty"`
	AfterMS           int   `json:"after_ms,omitempty"`
	SegmentBytes      int64 `json:"segment_bytes,omitempty"`
	MaxSegmentBytes   int64 `json:"max_segment_bytes,omitempty"`
	SegmentIntervalMS int   `json:"segment_interval_ms,omitempty"`
}

// TrustConfig names the client-identity trust rule the gateway applies. It
// must equal the target configuration's client_identity rule and revision.
type TrustConfig struct {
	RuleID   string `json:"rule_id"`
	Revision int    `json:"revision"`
}

// Limits bound gateway resources. Zero values select documented defaults.
type Limits struct {
	MaxSpoolBytes       int64 `json:"max_spool_bytes"`
	DrainTimeoutMS      int   `json:"drain_timeout_ms"`
	DrainMaxBytes       int64 `json:"drain_max_bytes"`
	DenyDrainBytes      int64 `json:"deny_drain_bytes"`
	DenyDrainTimeoutMS  int   `json:"deny_drain_timeout_ms"`
	UpgradeIdleSeconds  int   `json:"upgrade_idle_seconds"`
	BodyIdleTimeoutMS   int   `json:"body_idle_timeout_ms"`
	MaxHeaderBytes      int   `json:"max_header_bytes"`
	IdleTimeoutSeconds  int   `json:"idle_timeout_seconds"`
	ReadHeaderTimeoutMS int   `json:"read_header_timeout_ms"`
	// H2MaxConcurrentStreams bounds concurrent HTTP/2 streams per
	// connection (default 250).
	H2MaxConcurrentStreams int `json:"h2_max_concurrent_streams,omitempty"`
	// Pre-forward body inspection (E02): the longest wait for body bytes
	// (default 5000 ms, at most 60000) and the memory all inspections may
	// hold at once (default 32 MiB, at least 1 MiB + 32 KiB so one request
	// at the ceiling fits).
	InspectWaitMS      int   `json:"inspect_wait_ms,omitempty"`
	InspectMemoryBytes int64 `json:"inspect_memory_bytes,omitempty"`
}

// ApplyDefaults fills unset limits with their effective runtime values.
func (l *Limits) ApplyDefaults() {
	if l.MaxSpoolBytes == 0 {
		l.MaxSpoolBytes = 2 << 30
	}
	if l.DrainTimeoutMS == 0 {
		l.DrainTimeoutMS = 10000
	}
	if l.DenyDrainBytes == 0 {
		l.DenyDrainBytes = 64 << 10
	}
	if l.DenyDrainTimeoutMS == 0 {
		l.DenyDrainTimeoutMS = 2000
	}
	if l.UpgradeIdleSeconds == 0 {
		l.UpgradeIdleSeconds = 300
	}
	if l.BodyIdleTimeoutMS == 0 {
		l.BodyIdleTimeoutMS = 30000
	}
	if l.MaxHeaderBytes == 0 {
		l.MaxHeaderBytes = 64 << 10
	}
	if l.IdleTimeoutSeconds == 0 {
		l.IdleTimeoutSeconds = 120
	}
	if l.ReadHeaderTimeoutMS == 0 {
		l.ReadHeaderTimeoutMS = 10000
	}
	if l.H2MaxConcurrentStreams == 0 {
		l.H2MaxConcurrentStreams = 250
	}
	if l.InspectWaitMS == 0 {
		l.InspectWaitMS = 5000
	}
	if l.InspectMemoryBytes == 0 {
		l.InspectMemoryBytes = 32 << 20
	}
}

// LoadConfig reads and validates a gateway configuration file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("gateway config: %w", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	cfg.dir = filepath.Dir(abs)
	return &cfg, cfg.Validate()
}

// SetDir sets the base directory for relative paths.
func (c *Config) SetDir(dir string) { c.dir = dir }

// Path resolves p against the configuration directory.
func (c *Config) Path(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(c.dir, p)
}

// Validate checks the configuration. Unsupported trusted-proxy
// configuration is rejected rather than approximated.
func (c *Config) Validate() error {
	if c.Format != ConfigFormat && c.Format != ConfigFormatV2 {
		return fmt.Errorf("gateway config format must be %s or %s", ConfigFormat, ConfigFormatV2)
	}
	for name, v := range map[string]string{"installation": c.Installation, "target": c.Target, "producer": c.Producer} {
		if !contract.ValidName(v) {
			return fmt.Errorf("%s must match the name grammar", name)
		}
	}
	if len(c.TrustedProxies) > 0 {
		return errors.New("top-level trusted_proxies is not supported: forwarded headers are untrusted claims unless a v2 l7_trusted listener authenticates the proxy")
	}
	if d := c.Delivery; d != nil {
		if d.MaxInFlightUploads < 0 || d.MaxInFlightUploads > 64 || d.MaxInFlightBytes < 0 || (d.MaxInFlightBytes > 0 && d.MaxInFlightBytes < 1<<20) || d.MaxInFlightBytes > 1<<30 ||
			d.MaxBatchRecords < 0 || d.MaxBatchRecords > contract.MaxBatchRecords || d.MaxWindowRecords < 0 || d.MaxWindowRecords > 65536 {
			return errors.New("delivery: max_in_flight_uploads 0-64, max_in_flight_bytes 1 MiB-1 GiB, max_batch_records 0-256, max_window_records 0-65536 (0 takes the default)")
		}
	}
	if err := c.validateListeners(); err != nil {
		return err
	}
	switch c.CaptureFailurePolicy {
	case contract.CaptureAvailabilityPreferred, contract.CaptureEvidenceRequired:
	default:
		return errors.New("capture_failure_policy must be availability_preferred or evidence_required")
	}
	switch c.CaptureMode {
	case "", CaptureModeFull:
	case CaptureModeHitOnly:
		if c.CaptureFailurePolicy != contract.CaptureAvailabilityPreferred {
			return errors.New("capture_mode hit_only requires availability_preferred")
		}
	default:
		return errors.New("capture_mode must be full or hit_only")
	}
	if err := c.ValidateShapeExcludeSources(); err != nil {
		return err
	}
	if err := c.ValidateObservation(); err != nil {
		return err
	}
	if c.TLSChannelBinding {
		eligible := false
		for _, listener := range c.Listeners {
			eligible = eligible || listener.Kind == contract.ListenerProxyV2 && listener.TLS != nil
		}
		if c.Format != ConfigFormatV2 || !eligible {
			return errors.New("tls_channel_binding requires v2 capture and a PROXY v2 TLS listener")
		}
	}
	up, err := url.Parse(c.Upstream)
	if err != nil || (up.Scheme != "http" && up.Scheme != "https") || up.Host == "" || up.Path != "" && up.Path != "/" || up.User != nil {
		return errors.New("upstream must be an http(s)://host:port URL without path or credentials")
	}
	if !c.AllowNonLoopbackUp && !IsLoopbackHost(up.Hostname()) {
		return errors.New("upstream must be a loopback address in the native profile (allow_non_loopback_upstream is for isolated container networks)")
	}
	if c.Activation != ActivationObserving {
		pu, err := url.Parse(c.PlatformURL)
		if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
			return errors.New("platform_url must be an http(s) URL")
		}
		if c.StateDir == "" || c.SpoolKeyFile == "" || c.ProducerTokenFile == "" {
			return errors.New("state_dir, spool_key_file and producer_token_file are required")
		}
	}
	if c.Limits.MaxSpoolBytes < 0 || c.Limits.DrainMaxBytes < 0 || c.Limits.DenyDrainBytes < 0 || c.Limits.H2MaxConcurrentStreams < 0 {
		return errors.New("limits must not be negative")
	}
	if c.Limits.InspectWaitMS < 0 || c.Limits.InspectWaitMS > 60000 {
		return errors.New("limits.inspect_wait_ms must be within 0-60000")
	}
	if c.Limits.InspectMemoryBytes != 0 && c.Limits.InspectMemoryBytes < contract.CeilingMaxInspectBytes+32<<10 {
		return errors.New("limits.inspect_memory_bytes must hold at least one request at the 1 MiB inspection ceiling (1081344)")
	}
	if c.UpstreamTLS != nil && up.Scheme != "https" {
		return errors.New("upstream_tls requires an https upstream")
	}
	switch c.UpstreamAltSvc {
	case "", "strip", "pass":
	default:
		return errors.New("upstream_alt_svc must be strip or pass")
	}
	if c.Format == ConfigFormat && (c.EndpointsFile != "" || c.MaxAttempts != 0 || c.IngressReceipts != nil) {
		return errors.New("endpoints_file, max_attempts and ingress_receipts require gateway-config v2")
	}
	if c.Live != nil && (c.Format == ConfigFormat || c.Live.AfterMS < 0 || c.Live.SegmentBytes < 0 || c.Live.SegmentBytes > contract.MaxSegmentBytes ||
		c.Live.MaxSegmentBytes < 0 || c.Live.MaxSegmentBytes > contract.MaxSegmentBytes || c.Live.SegmentIntervalMS < 0) {
		return fmt.Errorf("live requires gateway-config v2 with non-negative settings and segment_bytes at most %d", contract.MaxSegmentBytes)
	}
	if c.MaxAttempts < 0 || c.MaxAttempts > 8 {
		return errors.New("max_attempts must be within 1-8")
	}
	if c.IngressReceipts != nil && c.IngressReceipts.SecretFile == "" {
		return errors.New("ingress_receipts needs secret_file")
	}
	for _, lc := range c.ListenerConfigs() {
		if lc.TLS != nil {
			if err := lc.TLS.Validate(); err != nil {
				return fmt.Errorf("listener %s: %w", lc.ID, err)
			}
			if c.Format == ConfigFormat && (lc.TLS.ClientAuth != "" || lc.TLS.HTTP2 != nil || lc.TLS.MinVersion != "" || lc.TLS.ClientCAFile != "") {
				return errors.New("tls client_auth, min_version and http2 require gateway-config v2")
			}
		}
	}
	return nil
}

// validateListeners checks the listener set of either format: v1 is one
// direct listener (listen, tls); v2 lists typed listeners.
func (c *Config) validateListeners() error {
	if c.Format == ConfigFormat {
		if len(c.Listeners) > 0 || c.Trust != nil {
			return errors.New("listeners and trust require gateway-config v2")
		}
		return validateListen(c.Listen, c.AllowNonLoopback)
	}
	if c.Listen != "" || c.TLS != nil {
		return errors.New("gateway-config v2 lists listeners instead of listen/tls")
	}
	if len(c.Listeners) == 0 || len(c.Listeners) > 8 {
		return errors.New("gateway-config v2 needs 1 to 8 listeners")
	}
	ids, addrs, proxied := map[string]bool{}, map[string]bool{}, false
	for _, l := range c.Listeners {
		if ids[l.ID] || addrs[l.Listen] {
			return fmt.Errorf("listener %s or its address is duplicated", l.ID)
		}
		ids[l.ID], addrs[l.Listen] = true, true
		if err := validateListen(l.Listen, c.AllowNonLoopback); err != nil {
			return fmt.Errorf("listener %s: %w", l.ID, err)
		}
		for _, cidr := range append(append([]string{}, l.AllowedSenders...), l.TrustedProxies...) {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return fmt.Errorf("listener %s: %q is not a CIDR prefix", l.ID, cidr)
			}
		}
		if l.Kind == contract.ListenerL7Trusted && l.OriginAuthTokenFile == "" {
			return fmt.Errorf("listener %s: an l7_trusted listener needs origin_auth_token_file", l.ID)
		}
		proxied = proxied || l.Kind != contract.ListenerDirect
	}
	if proxied && c.Trust == nil {
		return errors.New("proxy listeners need a trust rule (trust.rule_id, trust.revision) matching the target configuration")
	}
	if c.Trust != nil && (!contract.ValidName(c.Trust.RuleID) || c.Trust.Revision < 1) {
		return errors.New("trust needs a rule_id matching the name grammar and a revision of at least 1")
	}
	return nil
}

// TrustRule returns the configured trust rule and revision (direct-edge-v1
// revision 1 when none is configured).
func (c *Config) TrustRule() (string, int) {
	if c.Trust == nil {
		return contract.DirectTrustRule, 1
	}
	return c.Trust.RuleID, c.Trust.Revision
}

// ListenerConfigs returns the listeners of either format (v1: one direct
// listener named "edge").
func (c *Config) ListenerConfigs() []ListenerConfig {
	if c.Format == ConfigFormat {
		return []ListenerConfig{{ID: "edge", Kind: contract.ListenerDirect, Listen: c.Listen, TLS: c.TLS}}
	}
	return c.Listeners
}

// IsLoopbackHost reports whether an address names only the local host.
func IsLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func validateListen(addr string, allowNonLoopback bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1024 || n > 65535 {
		return errors.New("listen port must be within 1024-65535")
	}
	if !allowNonLoopback && !IsLoopbackHost(host) {
		return fmt.Errorf("listen host %q is not loopback", host)
	}
	return nil
}

// UpstreamTLS verifies an https upstream. Verification is never disabled:
// ca_file replaces the system roots, server_name sets the name checked and
// sent as SNI, and client_cert_file/client_key_file present a client
// certificate (mTLS).
type UpstreamTLS struct {
	CAFile         string `json:"ca_file,omitempty"`
	ServerName     string `json:"server_name,omitempty"`
	ClientCertFile string `json:"client_cert_file,omitempty"`
	ClientKeyFile  string `json:"client_key_file,omitempty"`
}

// IngressReceiptConfig authenticates attempt receipts from a retained
// ingress. secret_file holds the shared secret (owner-only, at least 32
// characters); required records a missing receipt as missing.
type IngressReceiptConfig struct {
	SecretFile string `json:"secret_file"`
	Required   bool   `json:"required"`
}

// ObservationConfig defines the bounded local aggregate output of an
// observing gateway. The route is a configured label for the application,
// never assembled from request paths, hosts or headers.
type ObservationConfig struct {
	ReportDir string `json:"report_dir"`
	RouteID   string `json:"route_id,omitempty"`
}

// ObservationConfigDigest is the binding used by the gateway minute scope.
func ObservationConfigDigest(cfg *Config) (string, error) {
	// Open applies transport and measurement defaults before it starts
	// the recorder. A plan computed from the rendered file binds the
	// same effective values.
	effective := *cfg
	effective.Limits.ApplyDefaults()
	config, err := json.Marshal(&effective)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(config)
	return hex.EncodeToString(digest[:]), nil
}
