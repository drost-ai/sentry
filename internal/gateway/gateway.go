// Package gateway assembles the sentry-gateway process: the capture and
// enforcement middleware in front of a reverse proxy to the configured
// upstream, the encrypted producer spool, the producer uploader and (from
// PF-09) the policy executor. The gateway holds only producer, executor and
// probe credentials; it never opens the platform catalog.
package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/capture"
	"github.com/drost-ai/sentry/internal/gateway/executor"
	"github.com/drost-ai/sentry/internal/gateway/listener"
	"github.com/drost-ai/sentry/internal/gateway/producer"
	"github.com/drost-ai/sentry/internal/gateway/spool"
	"github.com/drost-ai/sentry/internal/probe"
	"github.com/drost-ai/sentry/internal/seal"
)

// Gateway configuration formats. v1 (E01) has one direct listener given by
// listen/tls. v2 (E02) lists typed listeners (direct, restricted PROXY v2,
// trusted L7) and the gateway's client-identity trust rule.
const (
	ConfigFormat   = "drost.sentry.gateway-config.v1"
	ConfigFormatV2 = "drost.sentry.gateway-config.v2"
)

// Config is the gateway configuration. Relative paths resolve against the
// configuration file's directory.
type Config struct {
	Format               string     `json:"format"`
	Installation         string     `json:"installation"`
	Target               string     `json:"target"`
	Producer             string     `json:"producer"`
	Listen               string     `json:"listen"`
	Upstream             string     `json:"upstream"`
	PlatformURL          string     `json:"platform_url"`
	StateDir             string     `json:"state_dir"`
	SpoolKeyFile         string     `json:"spool_key_file"`
	ProducerTokenFile    string     `json:"producer_token_file"`
	ExecutorTokenFile    string     `json:"executor_token_file,omitempty"`
	ProbeKeyFile         string     `json:"probe_key_file,omitempty"`
	CaptureFailurePolicy string     `json:"capture_failure_policy"`
	TLS                  *TLSConfig `json:"tls,omitempty"`
	TrustedProxies       []string   `json:"trusted_proxies,omitempty"`
	AllowNonLoopback     bool       `json:"allow_non_loopback_listen,omitempty"`
	AllowNonLoopbackUp   bool       `json:"allow_non_loopback_upstream,omitempty"`
	Limits               Limits     `json:"limits"`
	// v2 only.
	Listeners []ListenerConfig `json:"listeners,omitempty"`
	Trust     *TrustConfig     `json:"trust,omitempty"`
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

func (c *Config) validateObservation() error {
	switch c.Activation {
	case "", "active":
		if c.Observation != nil {
			return errors.New("observation settings require activation observing")
		}
	case ActivationObserving:
		if c.Observation == nil || c.Observation.ReportDir == "" {
			return errors.New("activation observing requires observation.report_dir")
		}
		if c.Observation.RouteID != "" && !contract.ValidName(c.Observation.RouteID) {
			return errors.New("observation.route_id must match the name grammar")
		}
		if c.CaptureFailurePolicy != contract.CaptureAvailabilityPreferred {
			return errors.New("activation observing requires availability_preferred")
		}
		if c.Diagnostics != nil && c.Diagnostics.DeliveryTrace {
			return errors.New("activation observing cannot enable delivery tracing")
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
	DeliveryTrace bool `json:"delivery_trace,omitempty"`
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

// liveConfig returns the spool live configuration, or nil when disabled.
func (c *Config) liveConfig() *spool.LiveConfig {
	if c.Format != ConfigFormatV2 || (c.Live != nil && c.Live.Disabled) {
		return nil
	}
	lc := &spool.LiveConfig{}
	if l := c.Live; l != nil {
		lc.After = time.Duration(l.AfterMS) * time.Millisecond
		lc.SegmentBytes, lc.MaxSegmentBytes = l.SegmentBytes, l.MaxSegmentBytes
		lc.SegmentInterval = time.Duration(l.SegmentIntervalMS) * time.Millisecond
	}
	return lc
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

func (l *Limits) defaults() {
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
	if err := c.validateObservation(); err != nil {
		return err
	}
	up, err := url.Parse(c.Upstream)
	if err != nil || (up.Scheme != "http" && up.Scheme != "https") || up.Host == "" || up.Path != "" && up.Path != "/" || up.User != nil {
		return errors.New("upstream must be an http(s)://host:port URL without path or credentials")
	}
	if !c.AllowNonLoopbackUp && !isLoopbackHost(up.Hostname()) {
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

func isLoopbackHost(h string) bool {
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
	if !allowNonLoopback && !isLoopbackHost(host) {
		return fmt.Errorf("listen host %q is not loopback", host)
	}
	return nil
}

// Gateway is an assembled gateway.
type Gateway struct {
	Config   *Config
	Spool    *spool.Spool
	Capture  *capture.Middleware
	Producer *producer.Producer
	Executor *executor.Executor
	Log      *slog.Logger
	handler  http.Handler

	background []func(ctx context.Context)
	stopSealer chan struct{}
	sealerDone chan struct{}
	closeOnce  sync.Once
	traceFile  *os.File

	observation *observationRecorder

	// Connection layer (E02): one spec per configured listener, and the
	// registry that links accepted connections to their metadata.
	specs    []listener.Spec
	registry *listener.Registry
	// Listeners are the wrapped listeners of the running Serve (tests).
	Listeners []*listener.Listener
	// CertStats counts listener certificate reloads.
	CertStats CertStats
	// EndpointStats counts endpoint snapshot reloads.
	EndpointStats *EndpointStats
}

// Options are in-process overrides (tests).
type Options struct {
	Logger     *slog.Logger
	FailWrites *atomic.Bool
	Transport  http.RoundTripper // upstream transport base
	// PlatformTransport overrides the transport used to reach the platform
	// (tests inject delivery faults with it).
	PlatformTransport http.RoundTripper
}

// Open assembles the gateway.
func Open(cfg *Config, opts Options) (*Gateway, error) {
	// The standard library advertises RFC 8441 extended CONNECT (WebSocket
	// over HTTP/2) only when GODEBUG opts in. The gateway refuses CONNECT and
	// relays upgrades over HTTP/1.1, so it does not run with that opt-in.
	if strings.Contains(os.Getenv("GODEBUG"), "http2xconnect=1") {
		return nil, errors.New("GODEBUG http2xconnect=1 is not supported: the gateway does not offer extended CONNECT")
	}
	cfg.Limits.defaults()
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	if err := cfg.validateObservation(); err != nil {
		return nil, err
	}
	if cfg.Activation == ActivationObserving {
		return openObservingGateway(cfg, opts, logger)
	}
	ccfg := capture.Config{
		Upstream:         cfg.Upstream,
		FailurePolicy:    cfg.CaptureFailurePolicy,
		DrainTimeout:     time.Duration(cfg.Limits.DrainTimeoutMS) * time.Millisecond,
		DrainMaxBytes:    cfg.Limits.DrainMaxBytes,
		DenyDrainBytes:   cfg.Limits.DenyDrainBytes,
		DenyDrainTimeout: time.Duration(cfg.Limits.DenyDrainTimeoutMS) * time.Millisecond,
		UpgradeIdle:      time.Duration(cfg.Limits.UpgradeIdleSeconds) * time.Second,
		BodyIdle:         time.Duration(cfg.Limits.BodyIdleTimeoutMS) * time.Millisecond,
		InspectWait:      time.Duration(cfg.Limits.InspectWaitMS) * time.Millisecond,
		InspectMemory:    cfg.Limits.InspectMemoryBytes,
	}
	ccfg.TrustRule, ccfg.TrustRevision = cfg.TrustRule()
	ccfg.Live = cfg.liveConfig()
	ccfg.CapturePolicy = contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: cfg.CaptureFailurePolicy, Digest: capture.PolicyDigest(ccfg)}
	sp, err := spool.Open(spool.Options{
		Dir: cfg.Path(cfg.StateDir), KeyFile: cfg.Path(cfg.SpoolKeyFile), Installation: cfg.Installation,
		Target: cfg.Target, Producer: cfg.Producer, MaxBytes: cfg.Limits.MaxSpoolBytes, CapturePolicy: ccfg.CapturePolicy,
		FailWrites: opts.FailWrites,
	})
	if err != nil {
		return nil, err
	}
	stats := sp.Stats()
	logger.Info("spool opened", "epoch", stats.Epoch, "pending_records", stats.PendingRecords, "abandoned_in_flight", stats.AbandonedOnOpen, "orphans", stats.OrphansOnOpen)
	producerToken, err := apiclient.ReadTokenFile(cfg.Path(cfg.ProducerTokenFile))
	if err != nil {
		sp.Close()
		return nil, err
	}
	proxy, endpointStats, err := forwardingProxy(cfg, opts.Transport, logger)
	if err != nil {
		sp.Close()
		return nil, err
	}
	mw := capture.New(ccfg, sp, proxy, logger)
	g := &Gateway{Config: cfg, Spool: sp, Capture: mw, Log: logger, handler: mw, stopSealer: make(chan struct{}), sealerDone: make(chan struct{})}
	g.EndpointStats = endpointStats
	if g.specs, err = buildSpecs(cfg, logger, &g.CertStats); err != nil {
		sp.Close()
		return nil, err
	}
	g.registry = listener.NewRegistry(sp.RecordConnection)
	g.Producer = producer.New(sp, apiclient.New(cfg.PlatformURL, producerToken, opts.PlatformTransport), logger)
	if d := cfg.Delivery; d != nil {
		g.Producer.Config = producer.Config{MaxInFlightUploads: d.MaxInFlightUploads, MaxInFlightBytes: d.MaxInFlightBytes, MaxBatchRecords: d.MaxBatchRecords, MaxWindowRecords: d.MaxWindowRecords}
		g.Producer.Serial = d.Serial
	}
	if cfg.Diagnostics != nil && cfg.Diagnostics.DeliveryTrace {
		f, err := os.OpenFile(filepath.Join(cfg.Path(cfg.StateDir), "delivery-trace.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			sp.Close()
			return nil, err
		}
		g.traceFile = f
		var mu sync.Mutex
		g.Producer.OnTrace = func(tr producer.Trace) {
			line, _ := json.Marshal(tr)
			mu.Lock()
			f.Write(append(line, '\n'))
			mu.Unlock()
		}
	}
	if cfg.ExecutorTokenFile != "" {
		token, err := apiclient.ReadTokenFile(cfg.Path(cfg.ExecutorTokenFile))
		if err != nil {
			sp.Close()
			return nil, err
		}
		spoolKey, err := seal.LoadKeyFile(cfg.Path(cfg.SpoolKeyFile))
		if err != nil {
			sp.Close()
			return nil, err
		}
		g.Executor = executor.New(cfg.Target, apiclient.New(cfg.PlatformURL, token, opts.PlatformTransport), cfg.Path(cfg.StateDir), spoolKey, logger)
		g.Executor.SetTrust(cfg.TrustRule())
		if err := g.Executor.StartInstance(); err != nil {
			sp.Close()
			return nil, err
		}
		if err := g.Executor.LoadCache(); err != nil {
			sp.Close()
			return nil, err
		}
		mw.SetDecider(g.Executor)
		g.AddBackground(g.Executor.Run)
	}
	if cfg.ProbeKeyFile != "" {
		probeKey, err := seal.LoadKeyFile(cfg.Path(cfg.ProbeKeyFile))
		if err != nil {
			sp.Close()
			return nil, err
		}
		mw.SetProbeChecker(probe.NewChecker(probeKey, cfg.Target))
	}
	go func() {
		sp.Run(g.stopSealer)
		close(g.sealerDone)
	}()
	return g, nil
}

// forwardingProxy is shared by ordinary capture and observation.
func forwardingProxy(cfg *Config, base http.RoundTripper, logger *slog.Logger) (*httputil.ReverseProxy, *EndpointStats, error) {
	upstream, _ := url.Parse(cfg.Upstream)
	upTLS, err := upstreamTLS(cfg)
	if err != nil {
		return nil, nil, err
	}
	if base == nil {
		base = &http.Transport{
			TLSClientConfig:        upTLS,
			Proxy:                  nil, // never route upstream traffic through environment proxies
			DisableCompression:     true,
			ForceAttemptHTTP2:      false,
			MaxIdleConnsPerHost:    64,
			IdleConnTimeout:        90 * time.Second,
			MaxResponseHeaderBytes: 256 << 10,
			DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		}
	}
	var eps capture.EndpointSource
	maxAttempts := cfg.MaxAttempts
	endpointStats := &EndpointStats{}
	if cfg.EndpointsFile != "" {
		ef, err := loadEndpointFile(cfg.Path(cfg.EndpointsFile), cfg.Target, cfg.AllowNonLoopbackUp, logger, endpointStats)
		if err != nil {
			return nil, nil, err
		}
		eps = ef
		if maxAttempts == 0 {
			maxAttempts = 2
		}
	}
	var receipts *capture.ReceiptVerifier
	if cfg.IngressReceipts != nil {
		secret, err := readSecret(cfg.Path(cfg.IngressReceipts.SecretFile))
		if err != nil {
			return nil, nil, fmt.Errorf("ingress receipt secret: %w", err)
		}
		receipts = capture.NewReceiptVerifier(secret, cfg.IngressReceipts.Required)
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			// ReverseProxy re-encodes queries containing ';' or invalid
			// escapes before Rewrite runs. The gateway forwards exactly what
			// the client sent; policy matching treats such queries as
			// indeterminate instead (docs/decisions.md IMP-007).
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Host = pr.In.Host
			// Inbound forwarding headers were removed by Rewrite; assert only
			// what this gateway observed.
			pr.SetXForwarded()
			// Request trailer values arrive after the body; the outgoing
			// request was cloned before that, so share the incoming map so
			// the values present at body EOF are forwarded.
			pr.Out.Trailer = pr.In.Trailer
		},
		Transport:      capture.NewUpstreamTransport(base, eps, maxAttempts, receipts, cfg.Target),
		ModifyResponse: capture.ModifyResponse(cfg.UpstreamAltSvc == "pass"),
		ErrorHandler:   capture.ErrorHandler(logger),
		FlushInterval:  -1,
		ErrorLog:       slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	return proxy, endpointStats, nil
}

func openObservingGateway(cfg *Config, opts Options, logger *slog.Logger) (*Gateway, error) {
	// HTTP/2 debug logging bypasses the server's ErrorLog and can log
	// frames and headers directly. An observing gateway refuses that mode.
	for _, option := range strings.Split(os.Getenv("GODEBUG"), ",") {
		key, value, _ := strings.Cut(option, "=")
		if key == "http2debug" && value != "" && value != "0" {
			return nil, errors.New("activation observing cannot enable HTTP/2 debug logging")
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	discardLog := slog.New(slog.NewTextHandler(io.Discard, nil))
	proxy, endpoints, err := forwardingProxy(cfg, opts.Transport, discardLog)
	if err != nil {
		return nil, err
	}
	proxy.ErrorLog = log.New(io.Discard, "", 0)
	modify := proxy.ModifyResponse
	proxy.ModifyResponse = func(resp *http.Response) error {
		observeProxyResponse(resp)
		return modify(resp)
	}

	g := &Gateway{Config: cfg, Log: logger, EndpointStats: endpoints}
	g.specs, err = buildSpecs(cfg, discardLog, &g.CertStats)
	if err != nil {
		return nil, err
	}
	g.observation, err = openObservation(cfg, logger, nil)
	if err != nil {
		return nil, err
	}
	g.registry = listener.NewRegistry(nil)
	g.handler = g.observation.observeHTTP(capture.ObserveForward(proxy))
	return g, nil
}

// buildSpecs turns configured listeners into connection-layer specs: CIDR
// rules, the origin token digest and the TLS configuration.
func buildSpecs(cfg *Config, log *slog.Logger, stats *CertStats) ([]listener.Spec, error) {
	rule, rev := cfg.TrustRule()
	var out []listener.Spec
	for _, lc := range cfg.ListenerConfigs() {
		s := listener.Spec{ID: lc.ID, Kind: lc.Kind, TrustRule: rule, TrustRevision: rev,
			ProxyHeaderTimeout: time.Duration(lc.ProxyHeaderTimeoutMS) * time.Millisecond, MaxProxyHeaderBytes: lc.MaxProxyHeaderBytes,
			HandshakeTimeout: time.Duration(lc.HandshakeTimeoutMS) * time.Millisecond}
		for _, c := range lc.AllowedSenders {
			s.AllowedSenders = append(s.AllowedSenders, netip.MustParsePrefix(c).Masked())
		}
		for _, c := range lc.TrustedProxies {
			s.TrustedProxies = append(s.TrustedProxies, netip.MustParsePrefix(c).Masked())
		}
		if lc.OriginAuthTokenFile != "" {
			token, err := apiclient.ReadTokenFile(cfg.Path(lc.OriginAuthTokenFile))
			if err != nil {
				return nil, fmt.Errorf("listener %s origin token: %w", lc.ID, err)
			}
			if len(token) < 32 {
				return nil, fmt.Errorf("listener %s origin token must be at least 32 characters", lc.ID)
			}
			s.OriginAuthDigest = listener.DigestToken(token)
		}
		if lc.TLS != nil {
			tc, err := listenerTLS(cfg, lc.TLS, log.With("listener", lc.ID), stats)
			if err != nil {
				return nil, fmt.Errorf("listener %s: %w", lc.ID, err)
			}
			s.TLS = tc
		}
		if err := s.Validate(); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// Handler returns the capture handler (for in-process tests).
func (g *Gateway) Handler() http.Handler { return g.handler }

// AddBackground registers a goroutine started by Serve.
func (g *Gateway) AddBackground(fn func(ctx context.Context)) {
	g.background = append(g.background, fn)
}

// Server builds the HTTP server for the gateway listener. HTTP/2 is not
// offered: TLSNextProto is empty, so TLS clients negotiate HTTP/1.1.
// HTTP/2 is served by the standard library to TLS connections whose
// listener offered and negotiated h2 (ALPN); cleartext HTTP/2 (h2c) is never
// enabled.
func (g *Gateway) Server() *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	connState := g.registry.ConnState
	errorLog := slog.NewLogLogger(g.Log.Handler(), slog.LevelWarn)
	if g.observation != nil {
		connState = func(conn net.Conn, state http.ConnState) {
			g.registry.ConnState(conn, state)
			g.observation.connection(state)
		}
		errorLog = log.New(io.Discard, "", 0)
	}
	return &http.Server{
		Handler:           g.handler,
		ReadHeaderTimeout: time.Duration(g.Config.Limits.ReadHeaderTimeoutMS) * time.Millisecond,
		IdleTimeout:       time.Duration(g.Config.Limits.IdleTimeoutSeconds) * time.Second,
		MaxHeaderBytes:    g.Config.Limits.MaxHeaderBytes,
		ConnContext:       g.registry.ConnContext,
		ConnState:         connState,
		Protocols:         protocols,
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: g.Config.Limits.H2MaxConcurrentStreams},
		ErrorLog:          errorLog,
	}
}

// Listen binds every configured listener address, in configuration order.
func (g *Gateway) Listen() ([]net.Listener, error) {
	var out []net.Listener
	for _, lc := range g.Config.ListenerConfigs() {
		ln, err := net.Listen("tcp", lc.Listen)
		if err != nil {
			for _, l := range out {
				l.Close()
			}
			return nil, fmt.Errorf("listener %s: %w", lc.ID, err)
		}
		out = append(out, ln)
	}
	return out, nil
}

// Serve runs the listeners (raw TCP listeners in configuration order, from
// Listen), producer and background work until ctx ends, then drains
// in-flight captures and seals before returning. TLS, PROXY v2 and trusted
// proxy handling happen in the connection layer (internal/gateway/listener).
func (g *Gateway) Serve(ctx context.Context, raws ...net.Listener) error {
	if len(raws) != len(g.specs) {
		return fmt.Errorf("gateway has %d listeners configured, %d given", len(g.specs), len(raws))
	}
	srv := g.Server()
	bg, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	if g.Producer != nil {
		wg.Add(1)
		go func() { defer wg.Done(); g.Producer.Run(bg) }()
	}
	for _, fn := range g.background {
		fn := fn
		wg.Add(1)
		go func() { defer wg.Done(); fn(bg) }()
	}
	errCh := make(chan error, len(raws))
	g.Listeners = nil
	var record listener.Recorder
	if g.Spool != nil {
		record = g.Spool.RecordConnection
	}
	if g.observation != nil {
		g.Log.Info("gateway activation observing", "target", g.Config.Target)
	}
	for i, raw := range raws {
		ln := listener.New(raw, g.specs[i], g.registry, record)
		g.Listeners = append(g.Listeners, ln)
		go func() { errCh <- srv.Serve(ln) }()
		g.Log.Info("gateway listening", "listener", g.specs[i].ID, "kind", g.specs[i].Kind, "addr", ln.Addr().String(), "target", g.Config.Target, "tls", g.specs[i].TLS != nil)
	}
	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-errCh:
		if errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = nil
		}
	}
	shutdown, done := context.WithTimeout(context.Background(), 10*time.Second)
	srv.Shutdown(shutdown)
	done()
	if g.Capture != nil {
		g.Capture.Wait()
		// Give the producer a moment to deliver what was just sealed.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && g.Spool.Stats().PendingRecords > 0 && g.Producer.Stats.Connected.Load() {
			time.Sleep(50 * time.Millisecond)
		}
	}
	cancel()
	wg.Wait()
	return serveErr
}

// Close stops the sealer and closes the spool.
func (g *Gateway) Close() error {
	var err error
	g.closeOnce.Do(func() {
		if g.observation != nil {
			err = g.observation.close()
			return
		}
		g.Capture.Wait()
		close(g.stopSealer)
		<-g.sealerDone
		err = g.Spool.Close()
		if g.traceFile != nil {
			g.traceFile.Close()
		}
	})
	return err
}
