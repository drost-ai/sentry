// Package gateway assembles the sentry-gateway process: the capture and
// enforcement middleware in front of a reverse proxy to the configured
// upstream, the encrypted producer spool, the producer uploader and (from
// PF-09) the policy executor. The gateway holds only producer, executor and
// probe credentials; it never opens the platform catalog.
package gateway

import (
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

	observation   *observationRecorder
	qualification *qualificationPeaks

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
	cfg.Limits.ApplyDefaults()
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	if err := cfg.ValidateObservation(); err != nil {
		return nil, err
	}
	if cfg.Activation == ActivationObserving {
		return openObservingGateway(cfg, opts, logger)
	}
	ccfg := capture.Config{
		Upstream:         cfg.Upstream,
		FailurePolicy:    cfg.CaptureFailurePolicy,
		CaptureMode:      cfg.CaptureMode,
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
	for _, source := range cfg.ShapeExcludeSources {
		if prefix, err := contract.ParseSourcePrefix(source); err == nil { // validated when the configuration was read
			ccfg.ShapeExclude = append(ccfg.ShapeExclude, prefix)
		}
	}
	ccfg.Live = liveConfig(cfg)
	profile := "semantic_full"
	if cfg.CaptureMode == capture.CaptureModeHitOnly {
		profile = capture.CaptureModeHitOnly
	}
	ccfg.CapturePolicy = contract.CapturePolicyRef{Profile: profile, FailurePolicy: cfg.CaptureFailurePolicy, Digest: capture.PolicyDigest(ccfg)}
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
	if cfg.Diagnostics != nil && cfg.Diagnostics.QualificationPeaks {
		g.qualification = &qualificationPeaks{report: qualificationPeakReport{
			Format: "drost.sentry.gateway-qualification-peaks.v1", Installation: cfg.Installation,
			Target: cfg.Target, StartedUTCNS: time.Now().UnixNano(),
		}}
		g.handler = g.qualification.wrap(g.handler)
	}
	if g.specs, err = buildSpecs(cfg, logger, &g.CertStats); err != nil {
		sp.Close()
		return nil, err
	}
	g.registry = listener.NewRegistry(sp.RecordConnection)
	g.Producer = producer.New(sp, apiclient.New(cfg.PlatformURL, producerToken, opts.PlatformTransport), logger)
	g.Producer.RequireTLSChannelBinding = cfg.TLSChannelBinding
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
		g.AddBackground(g.runRouteShapeReporter)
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
		if cfg.TLSChannelBinding && cfg.Activation != ActivationObserving && lc.Kind == contract.ListenerProxyV2 {
			s.TLSChannelScope = strings.Join([]string{cfg.Installation, cfg.Target, cfg.Producer, lc.ID}, "\x00")
		}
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
	if g.qualification != nil {
		connState = func(conn net.Conn, state http.ConnState) {
			g.registry.ConnState(conn, state)
			g.qualification.connection(state)
		}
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
		if g.qualification != nil {
			err = errors.Join(err, g.qualification.close(g.Config.Path(g.Config.StateDir)))
		}
		if g.traceFile != nil {
			g.traceFile.Close()
		}
	})
	return err
}
