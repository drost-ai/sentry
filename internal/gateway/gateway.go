// Package gateway assembles the sentry-gateway process: the capture and
// enforcement middleware in front of a reverse proxy to the configured
// upstream, the encrypted producer spool, the producer uploader and (from
// PF-09) the policy executor. The gateway holds only producer, executor and
// probe credentials; it never opens the platform catalog.
package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/capture"
	"github.com/drost-ai/sentry/internal/gateway/executor"
	"github.com/drost-ai/sentry/internal/gateway/producer"
	"github.com/drost-ai/sentry/internal/gateway/spool"
	"github.com/drost-ai/sentry/internal/probe"
	"github.com/drost-ai/sentry/internal/seal"
)

// ConfigFormat identifies a gateway configuration file.
const ConfigFormat = "drost.sentry.gateway-config.v1"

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

	dir string
}

// TLSConfig enables a TLS listener with an operator-supplied certificate.
type TLSConfig struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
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
	if c.Format != ConfigFormat {
		return fmt.Errorf("gateway config format must be %s", ConfigFormat)
	}
	for name, v := range map[string]string{"installation": c.Installation, "target": c.Target, "producer": c.Producer} {
		if !contract.ValidName(v) {
			return fmt.Errorf("%s must match the name grammar", name)
		}
	}
	if len(c.TrustedProxies) > 0 {
		return errors.New("trusted_proxies is unsupported in the E01 direct-edge profile: forwarded headers are recorded as untrusted claims and never resolve client identity")
	}
	switch c.CaptureFailurePolicy {
	case contract.CaptureAvailabilityPreferred, contract.CaptureEvidenceRequired:
	default:
		return errors.New("capture_failure_policy must be availability_preferred or evidence_required")
	}
	if err := validateListen(c.Listen, c.AllowNonLoopback); err != nil {
		return err
	}
	up, err := url.Parse(c.Upstream)
	if err != nil || (up.Scheme != "http" && up.Scheme != "https") || up.Host == "" || up.Path != "" && up.Path != "/" || up.User != nil {
		return errors.New("upstream must be an http(s)://host:port URL without path or credentials")
	}
	if !c.AllowNonLoopbackUp && !isLoopbackHost(up.Hostname()) {
		return errors.New("upstream must be a loopback address in the native profile (allow_non_loopback_upstream is for isolated container networks)")
	}
	pu, err := url.Parse(c.PlatformURL)
	if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
		return errors.New("platform_url must be an http(s) URL")
	}
	if c.StateDir == "" || c.SpoolKeyFile == "" || c.ProducerTokenFile == "" {
		return errors.New("state_dir, spool_key_file and producer_token_file are required")
	}
	if c.Limits.MaxSpoolBytes < 0 || c.Limits.DrainMaxBytes < 0 || c.Limits.DenyDrainBytes < 0 {
		return errors.New("limits must not be negative")
	}
	return nil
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
	cfg.Limits.defaults()
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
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
	}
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
	upstream, _ := url.Parse(cfg.Upstream)
	base := opts.Transport
	if base == nil {
		base = &http.Transport{
			Proxy:                  nil, // never route upstream traffic through environment proxies
			DisableCompression:     true,
			ForceAttemptHTTP2:      false,
			MaxIdleConnsPerHost:    64,
			IdleConnTimeout:        90 * time.Second,
			MaxResponseHeaderBytes: 256 << 10,
			DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		}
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
		},
		Transport:     capture.UpstreamTransport{Base: base},
		ErrorHandler:  capture.ErrorHandler(logger),
		FlushInterval: -1,
		ErrorLog:      slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	mw := capture.New(ccfg, sp, proxy, logger)
	g := &Gateway{Config: cfg, Spool: sp, Capture: mw, Log: logger, handler: mw, stopSealer: make(chan struct{}), sealerDone: make(chan struct{})}
	g.Producer = producer.New(sp, apiclient.New(cfg.PlatformURL, producerToken, opts.PlatformTransport), logger)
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
		mw.SetProbeChecker(probeChecker{probe.NewChecker(probeKey, cfg.Target)})
	}
	go func() {
		sp.Run(g.stopSealer)
		close(g.sealerDone)
	}()
	return g, nil
}

type probeChecker struct{ c *probe.Checker }

// Check authenticates a probe header. A missing or invalid header means the
// request is ordinary traffic; it is never trusted as a probe.
func (p probeChecker) Check(r *http.Request) (*contract.Probe, bool) {
	h := r.Header.Get(probe.Header)
	if h == "" {
		return nil, false
	}
	pr, err := p.c.Verify(h, r.Method, r.RequestURI)
	if err != nil {
		return nil, false
	}
	return pr, true
}

// Handler returns the capture handler (for in-process tests).
func (g *Gateway) Handler() http.Handler { return g.handler }

// AddBackground registers a goroutine started by Serve.
func (g *Gateway) AddBackground(fn func(ctx context.Context)) {
	g.background = append(g.background, fn)
}

// Server builds the HTTP server for the gateway listener. HTTP/2 is not
// offered: TLSNextProto is empty, so TLS clients negotiate HTTP/1.1.
func (g *Gateway) Server() *http.Server {
	srv := &http.Server{
		Handler:           g.handler,
		ReadHeaderTimeout: time.Duration(g.Config.Limits.ReadHeaderTimeoutMS) * time.Millisecond,
		IdleTimeout:       time.Duration(g.Config.Limits.IdleTimeoutSeconds) * time.Second,
		MaxHeaderBytes:    g.Config.Limits.MaxHeaderBytes,
		ConnContext:       capture.ConnContext,
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ErrorLog:          slog.NewLogLogger(g.Log.Handler(), slog.LevelWarn),
	}
	if g.Config.TLS != nil {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	}
	return srv
}

// Serve runs the listener, producer and background work until ctx ends,
// then drains in-flight captures and seals before returning.
func (g *Gateway) Serve(ctx context.Context, ln net.Listener) error {
	srv := g.Server()
	bg, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); g.Producer.Run(bg) }()
	for _, fn := range g.background {
		fn := fn
		wg.Add(1)
		go func() { defer wg.Done(); fn(bg) }()
	}
	errCh := make(chan error, 1)
	go func() {
		if g.Config.TLS != nil {
			errCh <- srv.ServeTLS(ln, g.Config.Path(g.Config.TLS.CertFile), g.Config.Path(g.Config.TLS.KeyFile))
		} else {
			errCh <- srv.Serve(ln)
		}
	}()
	g.Log.Info("gateway listening", "addr", ln.Addr().String(), "target", g.Config.Target, "tls", g.Config.TLS != nil)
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
	g.Capture.Wait()
	// Give the producer a moment to deliver what was just sealed.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && g.Spool.Stats().PendingRecords > 0 && g.Producer.Stats.Connected.Load() {
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	wg.Wait()
	return serveErr
}

// Close stops the sealer and closes the spool.
func (g *Gateway) Close() error {
	var err error
	g.closeOnce.Do(func() {
		g.Capture.Wait()
		close(g.stopSealer)
		<-g.sealerDone
		err = g.Spool.Close()
	})
	return err
}
