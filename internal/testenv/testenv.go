// Package testenv is test infrastructure: it runs a real platform, fixture
// and gateway on loopback listeners in one process, with credentials issued
// through the admin API exactly as drostctl does. Components talk over real
// HTTP; nothing here bypasses an authority boundary except that tests may
// inspect the platform store directly to assert durable state.
package testenv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/keys"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
)

// Installation and target names used by tests.
const (
	Installation = "local-test"
	Target       = "demo-web"
	Producer     = "gw-1"
)

// SyncBuffer is a goroutine-safe log sink.
type SyncBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	mirror    io.Writer
	mirrorErr error
}

func (b *SyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.buf.Write(p)
	if err == nil && b.mirror != nil {
		written, writeErr := b.mirror.Write(p)
		if writeErr == nil && written != len(p) {
			writeErr = io.ErrShortWrite
		}
		if writeErr != nil {
			if b.mirrorErr == nil {
				b.mirrorErr = writeErr
			}
			return n, writeErr
		}
	}
	return n, err
}

// SetMirror preserves live metadata logs independently of test teardown. The
// buffer still retains its usual contents; errors remain sticky for the guard.
func (b *SyncBuffer) SetMirror(w io.Writer) { b.mu.Lock(); defer b.mu.Unlock(); b.mirror = w }
func (b *SyncBuffer) MirrorError() error    { b.mu.Lock(); defer b.mu.Unlock(); return b.mirrorErr }

// String returns everything written.
func (b *SyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Options customize the environment.
type Options struct {
	// PreserveState retains this private fixture directory after Close/test exit.
	// Diagnostic callers own explicit cleanup; servers still stop normally.
	PreserveState bool

	CustodyRuntime string
	// InlineCommit enables the default-off small-body composition before serving.
	InlineCommit      bool
	StoreFaults       *store.Faults
	GroupRetention    *store.GroupRetention
	SharedPayloads    bool
	ScopedNativeReads bool
	// GroupedHTTP enables the default-off E11 prototype layout.
	GroupedHTTP bool
	// IncidentProtectionSeconds is platform.Config.IncidentProtectionSeconds
	// (zero: incident claims never expire, as before the setting existed).
	IncidentProtectionSeconds int64
	FailurePolicy             string
	CaptureMode               string
	ShapeExcludeSources       []string // gateway shape_exclude_sources
	GatewayLimits             gateway.Limits
	FailWrites                *atomic.Bool
	PlatformTransport         http.RoundTripper
	UpstreamOverride          string // use this upstream instead of the fixture
	TLS                       *gateway.TLSConfig
	NoGateway                 bool
	JournalRetention          uint64
	Metadata                  *retention.MetadataConfig
	// SetupPlatform runs after the platform is assembled and before it serves.
	SetupPlatform func(p *platform.Platform)
	// SetupGateway runs after the gateway is assembled and before it serves.
	SetupGateway func(g *gateway.Gateway)
	// Listeners, when set, make the gateway configuration v2 with these
	// listeners (their listen addresses are placeholders; the environment
	// binds a loopback port per listener and keeps it across restarts).
	Listeners []gateway.ListenerConfig
	Trust     *gateway.TrustConfig
	// ProbeCAFile lets the platform's verification prober trust an https
	// gateway listener's test CA.
	ProbeCAFile string
	// UpstreamTLS configures verified TLS to an https upstream.
	UpstreamTLS *gateway.UpstreamTLS
	// EndpointsFile, MaxAttempts and IngressReceipts configure endpoint
	// snapshots, attempts and ingress receipts (v2 configurations).
	EndpointsFile   string
	MaxAttempts     int
	IngressReceipts *gateway.IngressReceiptConfig
	// EmergencyKey configures the platform's emergency activation key
	// (secrets/emergency.key), for restoration tests.
	EmergencyKey bool
	// Diagnostics configures the gateway's diagnostics outputs.
	Diagnostics *gateway.Diagnostics
	// Delivery configures the gateway's batched delivery.
	Delivery *gateway.DeliverySettings
	// Archive enables the platform's archive: "local" (versioned local
	// directory) or "s3" (the S3 adapter against an in-process test-only
	// protocol fixture). Empty uses SENTRY_TEST_ARCHIVE, else none.
	Archive string
	// ArchiveTune adjusts the archive configuration (bounds, eviction).
	ArchiveTune func(*platform.ArchiveConfig)
	// PlatformClock replaces the platform catalog's clock (retention
	// tests advance it).
	PlatformClock func() time.Time
	// Catalog selects the platform's catalog backend: "bbolt", or
	// "postgresql" (a fresh database on the test process's real server,
	// migrated by its schema owner and opened as the runtime role). Empty
	// uses SENTRY_TEST_CATALOG, else bbolt.
	Catalog string
	// WriterLanes opts PostgreSQL fixtures into the experimental scheduler.
	WriterLanes    int
	IngestPriority bool
}

// CatalogBackend returns the backend the environment's platform uses.
func (e *Env) CatalogBackend() string { return e.catalog }

// Env is a running environment.
type Env struct {
	T    testing.TB
	Dir  string
	Opts Options

	catalog string
	// ObjectStore is the archive's protocol fixture control (s3 archive).
	ObjectStore *fixture.Control
	// PG and PGServer are the catalog database and server when the
	// environment runs on PostgreSQL.
	PG       *pgtest.Database
	PGServer *pgtest.Server

	PlatformCfg  *platform.Config
	Platform     *platform.Platform
	PlatformAddr string
	PlatformLogs *SyncBuffer
	stopPlatform func()
	// Separate from clients and transports created to test wire recovery.
	platformFixtureTransport http.Transport

	Fixture           *fixture.App
	FixtureAddr       string
	FixtureIntrospect string
	stopFixture       func()

	GatewayCfg  *gateway.Config
	Gateway     *gateway.Gateway
	GatewayAddr string
	GatewayLogs *SyncBuffer
	stopGateway func()
	// ListenerAddrs are the bound addresses per listener ID (v2).
	ListenerAddrs map[string]string

	AdminToken string
	Tokens     map[string]string
	Principals map[string]contract.Principal

	// Contract validates every platform response served during the test.
	Contract *ContractChecker

	nestedMu sync.Mutex
	nested   []string
}

// PlatformURL returns the platform base URL.
func (e *Env) PlatformURL() string { return "http://" + e.PlatformAddr }

// GatewayURL returns the gateway base URL (the first listener).
func (e *Env) GatewayURL() string {
	tls := e.Opts.TLS != nil
	if len(e.Opts.Listeners) > 0 {
		tls = e.Opts.Listeners[0].TLS != nil
	}
	if tls {
		return "https://" + e.GatewayAddr
	}
	return "http://" + e.GatewayAddr
}

// ListenerAddr returns the bound address of a v2 listener.
func (e *Env) ListenerAddr(id string) string { return e.ListenerAddrs[id] }

// Store returns the platform catalog (for durable-state assertions).
func (e *Env) Store() *store.Store { return e.Platform.Store }

// Start launches platform, fixture and gateway.
func Start(t testing.TB, opts Options) *Env {
	t.Helper()
	if opts.FailurePolicy == "" {
		opts.FailurePolicy = contract.CaptureAvailabilityPreferred
	}
	var dir string
	if opts.PreserveState {
		var err error
		dir, err = os.MkdirTemp("", "sentry-testenv-retained-")
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("retained private fixture state: %s", dir)
	} else {
		dir = t.TempDir()
	}
	e := &Env{T: t, Dir: dir, Opts: opts, Tokens: map[string]string{}, Principals: map[string]contract.Principal{}, Contract: newContractChecker()}
	secrets := filepath.Join(dir, "secrets")
	for _, d := range []string{secrets, filepath.Join(dir, "platform-state"), filepath.Join(dir, "gateway-state")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, k := range []string{"platform.key", "spool.key", "probe.key"} {
		if _, err := seal.GenerateKeyFile(filepath.Join(secrets, k), k); err != nil {
			t.Fatal(err)
		}
	}
	token, digest := auth.NewToken(contract.RoleAdmin)
	e.AdminToken = token
	writeSecret(t, filepath.Join(secrets, "admin.token.sha256"), digest)
	e.PlatformCfg = &platform.Config{CustodyRuntime: opts.CustodyRuntime, ExperimentalGroupedHTTP: opts.GroupedHTTP, ExperimentalScopedNativeReads: opts.ScopedNativeReads, GroupRetention: opts.GroupRetention, ExperimentalSharedPayloads: opts.SharedPayloads || os.Getenv("SENTRY_TEST_SHARED_PAYLOADS") == "1",
		Format: platform.ConfigFormat, Installation: Installation, StateDir: "platform-state", KeyFile: "secrets/platform.key",
		Listen: "127.0.0.1:0", AdminTokenDigestFile: "secrets/admin.token.sha256", ProbeKeyFile: "secrets/probe.key",
		JournalRetention: opts.JournalRetention, Metadata: opts.Metadata, ProbeCAFile: opts.ProbeCAFile, Clock: opts.PlatformClock, StoreFaults: opts.StoreFaults, IncidentProtectionSeconds: opts.IncidentProtectionSeconds,
	}
	if opts.EmergencyKey {
		if _, err := seal.GenerateKeyFile(filepath.Join(secrets, "emergency.key"), "emergency.key"); err != nil {
			t.Fatal(err)
		}
		e.PlatformCfg.EmergencyKeyFile = "secrets/emergency.key"
	}
	e.PlatformCfg.SetDir(dir)
	e.setupCatalog(secrets)
	e.setupArchive(secrets)
	e.StartPlatform()
	e.startFixture()
	e.provision()
	if !opts.NoGateway {
		e.StartGateway()
	}
	t.Cleanup(e.Close)
	return e
}

func writeSecret(t testing.TB, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
}

// listenStable binds addr, or a fresh loopback port when addr is empty.
func listenStable(t testing.TB, addr string) net.Listener {
	t.Helper()
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	var ln net.Listener
	var err error
	for i := 0; i < 50; i++ {
		ln, err = net.Listen("tcp", addr)
		if err == nil {
			return ln
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("listen %s: %v", addr, err)
	return nil
}

// FixturePlatformHTTPClient returns a client for ordinary test assertions
// against this environment's platform. The client keeps its credentials and
// address across a fixture restart. The fixture retires its own idle sockets
// after stopping the listener, without affecting independently owned clients.
// Tests of transport failure or replay should use their own client.
func (e *Env) FixturePlatformHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &e.platformFixtureTransport}
}

// StartPlatform (re)starts the platform on its previous address.
func (e *Env) StartPlatform() {
	e.T.Helper()
	e.PlatformLogs = &SyncBuffer{}
	p, err := platform.Open(e.PlatformCfg, slog.New(slog.NewJSONHandler(e.PlatformLogs, nil)))
	if err != nil {
		e.T.Fatal(err)
	}
	p.WrapHandler = e.Contract.Wrap
	p.Store.DetectNestedTx(func(stack string) {
		e.nestedMu.Lock()
		e.nested = append(e.nested, stack)
		e.nestedMu.Unlock()
	})
	if e.Opts.SetupPlatform != nil {
		e.Opts.SetupPlatform(p)
	}
	if e.Opts.InlineCommit || os.Getenv("SENTRY_TEST_INLINE_COMMIT") == "1" {
		p.Ingest.EnableInlineCommitExperiment()
	}
	if os.Getenv("SENTRY_TEST_ARCHIVE_PLACEMENTS") == "1" && p.Archive != nil {
		p.Archive.Archiver.EnablePlacementHintsExperiment()
	}
	ln := listenStable(e.T, e.PlatformAddr)
	e.PlatformAddr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		p.Serve(ctx, ln)
		close(done)
	}()
	e.Platform = p
	e.stopPlatform = func() {
		cancel()
		<-done
		p.Close()
	}
}

// StopPlatform stops the platform (its address stays reserved for restart).
func (e *Env) StopPlatform() {
	if e.stopPlatform != nil {
		e.watchStop("platform", e.stopPlatform)
		e.stopPlatform = nil
		e.platformFixtureTransport.CloseIdleConnections()
	}
}

// stopDeadline bounds a component stop. Shutdown is itself bounded, so a
// stop that outlives this is a hang: the goroutine stacks are written out
// so it is diagnosable instead of surfacing only as the package timeout.
const stopDeadline = 60 * time.Second

func (e *Env) watchStop(name string, stop func()) {
	done := make(chan struct{})
	timer := time.AfterFunc(stopDeadline, func() {
		select {
		case <-done:
			return
		default:
		}
		fmt.Fprintf(os.Stderr, "testenv: stopping %s took longer than %s; goroutines:\n", name, stopDeadline)
		pprof.Lookup("goroutine").WriteTo(os.Stderr, 2)
	})
	stop()
	close(done)
	timer.Stop()
}

func (e *Env) startFixture() {
	e.Fixture = fixture.New()
	app := listenStable(e.T, "")
	intro := listenStable(e.T, "")
	e.FixtureAddr, e.FixtureIntrospect = app.Addr().String(), intro.Addr().String()
	s1 := &http.Server{Handler: e.Fixture.Handler(), ReadHeaderTimeout: 5 * time.Second}
	s2 := &http.Server{Handler: e.Fixture.IntrospectionHandler()}
	go s1.Serve(app)
	go s2.Serve(intro)
	e.stopFixture = func() { s1.Close(); s2.Close() }
}

// AdminClient returns an API client authenticated as admin.
func (e *Env) AdminClient() *apiclient.Client {
	return apiclient.New(e.PlatformURL(), e.AdminToken, nil)
}

// Client returns an API client for a provisioned principal name.
func (e *Env) Client(name string) *apiclient.Client {
	return apiclient.New(e.PlatformURL(), e.Tokens[name], nil)
}

func (e *Env) provision() {
	e.T.Helper()
	admin := e.AdminClient()
	for _, p := range []contract.CreatePrincipalRequest{
		{Name: "gw-1-producer", Role: contract.RoleProducer, Target: Target, Producer: Producer},
		{Name: "gw-1-executor", Role: contract.RoleExecutor, Target: Target},
		{Name: "reader", Role: contract.RoleReader},
		{Name: "defender", Role: contract.RoleDefender},
		{Name: "defender-2", Role: contract.RoleDefender},
	} {
		var issued contract.IssuedCredential
		if err := admin.Do(context.Background(), "POST", "/v1/admin/principals", p, &issued); err != nil {
			e.T.Fatalf("provision %s: %v", p.Name, err)
		}
		e.Tokens[p.Name] = issued.Token
		e.Principals[p.Name] = issued.Principal
		writeSecret(e.T, filepath.Join(e.Dir, "secrets", p.Name+".token"), issued.Token)
	}
}

// StartGateway (re)starts the gateway on its previous address.
func (e *Env) StartGateway() {
	e.T.Helper()
	upstream := "http://" + e.FixtureAddr
	if e.Opts.UpstreamOverride != "" {
		upstream = e.Opts.UpstreamOverride
	}
	if e.GatewayCfg == nil {
		e.GatewayCfg = &gateway.Config{
			Format: gateway.ConfigFormat, Installation: Installation, Target: Target, Producer: Producer,
			Listen: "127.0.0.1:18000", Upstream: upstream, PlatformURL: e.PlatformURL(), StateDir: "gateway-state",
			SpoolKeyFile: "secrets/spool.key", ProducerTokenFile: "secrets/gw-1-producer.token",
			ExecutorTokenFile: "secrets/gw-1-executor.token", ProbeKeyFile: "secrets/probe.key",
			CaptureFailurePolicy: e.Opts.FailurePolicy, CaptureMode: e.Opts.CaptureMode, Limits: e.Opts.GatewayLimits, TLS: e.Opts.TLS,
			ShapeExcludeSources: e.Opts.ShapeExcludeSources,
		}
		if len(e.Opts.Listeners) > 0 {
			e.GatewayCfg.Format, e.GatewayCfg.Listen, e.GatewayCfg.TLS = gateway.ConfigFormatV2, "", nil
			e.GatewayCfg.Listeners, e.GatewayCfg.Trust = e.Opts.Listeners, e.Opts.Trust
		}
		e.GatewayCfg.UpstreamTLS = e.Opts.UpstreamTLS
		e.GatewayCfg.EndpointsFile, e.GatewayCfg.MaxAttempts, e.GatewayCfg.IngressReceipts = e.Opts.EndpointsFile, e.Opts.MaxAttempts, e.Opts.IngressReceipts
		e.GatewayCfg.Diagnostics = e.Opts.Diagnostics
		e.GatewayCfg.Delivery = e.Opts.Delivery
		e.GatewayCfg.SetDir(e.Dir)
		if err := e.GatewayCfg.Validate(); err != nil {
			e.T.Fatal(err)
		}
	}
	e.GatewayLogs = &SyncBuffer{}
	g, err := gateway.Open(e.GatewayCfg, gateway.Options{Logger: slog.New(slog.NewJSONHandler(e.GatewayLogs, nil)), FailWrites: e.Opts.FailWrites, PlatformTransport: e.Opts.PlatformTransport})
	if err != nil {
		e.T.Fatal(err)
	}
	if e.Opts.SetupGateway != nil {
		e.Opts.SetupGateway(g)
	}
	if e.ListenerAddrs == nil {
		e.ListenerAddrs = map[string]string{}
	}
	var lns []net.Listener
	for i, lc := range e.GatewayCfg.ListenerConfigs() {
		ln := listenStable(e.T, e.ListenerAddrs[lc.ID])
		e.ListenerAddrs[lc.ID] = ln.Addr().String()
		if i == 0 {
			e.GatewayAddr = ln.Addr().String()
		}
		lns = append(lns, ln)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		g.Serve(ctx, lns...)
		close(done)
	}()
	e.Gateway = g
	e.stopGateway = func() {
		cancel()
		<-done
		g.Close()
	}
}

// StopGateway stops the gateway gracefully.
func (e *Env) StopGateway() {
	if e.Gateway != nil {
		if n := e.Gateway.Capture.Stats.InvalidRecords.Load(); n > 0 {
			e.T.Errorf("gateway sealed %d records that failed its contract self-check:\n%s", n, e.GatewayLogs.String())
		}
	}
	if e.stopGateway != nil {
		e.watchStop("gateway", e.stopGateway)
		e.stopGateway = nil
	}
}

// Close stops everything and reports contract violations.
func (e *Env) Close() {
	e.StopGateway()
	e.StopPlatform()
	if e.stopFixture != nil {
		e.stopFixture()
		e.stopFixture = nil
	}
	for _, v := range e.Contract.Violations() {
		e.T.Errorf("contract violation: %s", v)
	}
	e.nestedMu.Lock()
	defer e.nestedMu.Unlock()
	if len(e.nested) > 0 {
		e.T.Errorf("%d catalog transactions were opened inside another on the same goroutine (deadlock risk); first:\n%s", len(e.nested), e.nested[0])
	}
}

// WaitFor polls cond until it is true or the timeout expires.
func (e *Env) WaitFor(what string, timeout time.Duration, cond func() bool) {
	e.T.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.T.Fatalf("timed out after %s waiting for %s", timeout, what)
}

// Events returns every journal event of the given type.
func (e *Env) Events(eventType string) []contract.Event {
	events, _, _, _, err := e.Store().ReadEvents(0, 1<<20, 1<<20, func(ev *contract.Event) bool { return eventType == "" || ev.Type == eventType })
	if err != nil {
		e.T.Fatal(err)
	}
	return events
}

// WaitObservations waits until at least n observation events exist and
// returns their evidence IDs in journal order.
func (e *Env) WaitObservations(n int, timeout time.Duration) []string {
	e.T.Helper()
	var ids []string
	e.WaitFor(fmt.Sprintf("%d observations", n), timeout, func() bool {
		ids = ids[:0]
		for _, ev := range e.Events(contract.EventObservationRecorded) {
			ids = append(ids, ev.Subject.ID)
		}
		return len(ids) >= n
	})
	return ids
}

// WaitTransactions waits until at least n final HTTP transaction records
// exist and returns their evidence IDs in journal order. Connection,
// open-stage and segment records are skipped: under load they interleave
// with transactions, so a position among all observations does not name a
// request (EC-14 EL3-01).
func (e *Env) WaitTransactions(n int, timeout time.Duration) []string {
	e.T.Helper()
	var ids []string
	e.WaitFor(fmt.Sprintf("%d transaction records", n), timeout, func() bool {
		ids = ids[:0]
		for _, ev := range e.Events(contract.EventObservationRecorded) {
			rec, _, err := e.Store().RawRecord(ev.Subject.ID)
			if err != nil {
				e.T.Fatal(err)
			}
			if rec.Kind == contract.KindHTTPTransaction && rec.Stage() == contract.StageFinal {
				ids = append(ids, ev.Subject.ID)
			}
		}
		return len(ids) >= n
	})
	return ids
}

var introspectClient = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}

// Received reads the fixture's introspection endpoint over HTTP.
func (e *Env) Received(marker string) []fixture.Received {
	resp, err := introspectClient.Get("http://" + e.FixtureIntrospect + "/__fixture/received?marker=" + url.QueryEscape(marker))
	if err != nil {
		e.T.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Received []fixture.Received `json:"received"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	return out.Received
}

// Body reads a decrypted, verified body part from the platform store: the
// record's blob, or for a live transaction's final record its committed
// segments in order.
func (e *Env) Body(evidenceID, part string) []byte {
	e.T.Helper()
	if rec, _, err := e.Store().RawRecord(evidenceID); err == nil && rec.HTTP != nil && len(rec.HTTP.Segments) > 0 {
		for _, m := range rec.HTTP.Segments {
			if m.Part != part {
				continue
			}
			r, _, err := e.Store().TransactionBody(rec.Identity.Target, rec.HTTP.RequestID, part, 0, 0)
			if err != nil {
				e.T.Fatalf("transaction body %s/%s: %v", evidenceID, part, err)
			}
			defer r.Close()
			data, err := io.ReadAll(r)
			if err != nil {
				e.T.Fatalf("read transaction body %s/%s: %v", evidenceID, part, err)
			}
			return data
		}
	}
	r, err := e.Store().OpenBody(evidenceID, part)
	if err != nil {
		e.T.Fatalf("open body %s/%s: %v", evidenceID, part, err)
	}
	defer r.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		e.T.Fatalf("read body %s/%s: %v", evidenceID, part, err)
	}
	return data
}

// setupCatalog configures the selected catalog backend.
func (e *Env) setupCatalog(secrets string) {
	e.catalog = e.Opts.Catalog
	if e.catalog == "" {
		e.catalog = os.Getenv("SENTRY_TEST_CATALOG")
	}
	switch e.catalog {
	case "", "bbolt":
		e.catalog = "bbolt"
		return
	case "postgresql":
	default:
		e.T.Fatalf("unknown catalog backend %q", e.catalog)
	}
	srv := pgtest.Shared(e.T)
	e.PG = srv.NewDatabase(e.T)
	e.PGServer = srv
	for name, dsn := range map[string]string{"catalog.dsn": e.PG.RuntimeDSN, "catalog-owner.dsn": e.PG.OwnerDSN} {
		if err := os.WriteFile(filepath.Join(secrets, name), []byte(dsn+"\n"), 0o600); err != nil {
			e.T.Fatal(err)
		}
	}
	e.PlatformCfg.Catalog = &platform.CatalogConfig{Backend: "postgresql", PostgreSQL: &platform.PostgreSQLConfig{DSNFile: "secrets/catalog.dsn", Schema: "sentry_" + strings.ReplaceAll(Installation, "-", "_"), AllowInsecureLocal: true}}
	e.PlatformCfg.Catalog.PostgreSQL.ExperimentalWriterLanes = e.Opts.WriterLanes
	if e.Opts.WriterLanes == 0 && os.Getenv("SENTRY_TEST_WRITER_LANES") == "3" {
		e.PlatformCfg.Catalog.PostgreSQL.ExperimentalWriterLanes = 3
	}
	e.PlatformCfg.Catalog.PostgreSQL.ExperimentalIngestPriority = e.Opts.IngestPriority || (os.Getenv("SENTRY_TEST_INGEST_PRIORITY") == "1" && e.PlatformCfg.Catalog.PostgreSQL.ExperimentalWriterLanes != 3)
	if _, err := platform.MigrateCatalog(e.PlatformCfg, filepath.Join(secrets, "catalog-owner.dsn"), "sentry_runtime"); err != nil {
		e.T.Fatal(err)
	}
}

// setupArchive configures the selected archive.
func (e *Env) setupArchive(secrets string) {
	kind := e.Opts.Archive
	if kind == "" {
		kind = os.Getenv("SENTRY_TEST_ARCHIVE")
	}
	if kind == "" || kind == "none" {
		return
	}
	ring := filepath.Join(secrets, "archive-ring")
	if _, err := keys.AddLocalKey(ring); err != nil {
		e.T.Fatal(err)
	}
	if _, err := keys.AddLocalKey(filepath.Join(secrets, "preservation-ring")); err != nil {
		e.T.Fatal(err)
	}
	a := &platform.ArchiveConfig{Adapter: kind, Keys: platform.ArchiveKeysConfig{Provider: "local", LocalRingDir: "secrets/archive-ring"}, SegmentMaxAgeSeconds: 1,
		PreservationKeys: &platform.ArchiveKeysConfig{Provider: "local", LocalRingDir: "secrets/preservation-ring"}}
	switch kind {
	case "local":
		a.Local = &platform.LocalArchive{Dir: "archive"}
	case "s3":
		os.WriteFile(filepath.Join(secrets, "fixture-admin.token"), []byte("fixture-admin-token-0000000000"), 0o600)
		allow := []string{"s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts", "s3:GetObject", "s3:GetObjectVersion", "s3:ListBucketVersions",
			"s3:ListBucketMultipartUploads", "s3:GetBucketVersioning", "s3:GetLifecycleConfiguration", "s3:GetBucketObjectLockConfiguration", "s3:GetEncryptionConfiguration"}
		creds := []fixture.ObjectStoreCredential{
			{AccessKey: "AKIAWRITER", SecretKey: "writer-secret", Prefix: Installation + "/", Allow: allow},
			{AccessKey: "AKIAREADER", SecretKey: "reader-secret", Prefix: Installation + "/", Allow: []string{"s3:GetObject", "s3:GetObjectVersion", "s3:ListBucketVersions"}},
			{AccessKey: "AKIADELETE", SecretKey: "delete-secret", Prefix: Installation + "/", Allow: []string{"s3:DeleteObjectVersion", "s3:ListBucketVersions"}},
		}
		store, err := fixture.NewObjectStore(fixture.ObjectStoreConfig{Format: fixture.ObjectStoreFormat, Region: "us-test-1",
			Buckets: []fixture.ObjectStoreBucket{{Name: "archive", Versioning: "Enabled"}}, Credentials: creds, AdminTokenFile: filepath.Join(secrets, "fixture-admin.token")})
		if err != nil {
			e.T.Fatal(err)
		}
		srv := httptest.NewServer(store)
		e.T.Cleanup(srv.Close)
		e.ObjectStore = &fixture.Control{URL: srv.URL, Token: "fixture-admin-token-0000000000"}
		cred := func(c fixture.ObjectStoreCredential) platform.AWSCredentials {
			name := "aws-" + strings.ToLower(c.AccessKey) + ".json"
			data, _ := json.Marshal(map[string]string{"access_key_id": c.AccessKey, "secret_access_key": c.SecretKey})
			os.WriteFile(filepath.Join(secrets, name), data, 0o600)
			return platform.AWSCredentials{Source: "static_file", File: "secrets/" + name}
		}
		deleter := cred(creds[2])
		a.S3 = &platform.S3Archive{Bucket: "archive", Prefix: Installation + "/", Region: "us-test-1", Endpoint: srv.URL, Writer: cred(creds[0]), Reader: cred(creds[1]), Deleter: &deleter}
	default:
		e.T.Fatalf("unknown archive %q", kind)
	}
	// Qualification can exercise every archive-enabled platform fixture in
	// indexed mode. Explicit per-test tuning remains authoritative.
	switch os.Getenv("SENTRY_TEST_INDEXED_ARCHIVE_WORK") {
	case "", "0":
	case "1":
		a.ExperimentalIndexedWork = true
	default:
		e.T.Fatal("SENTRY_TEST_INDEXED_ARCHIVE_WORK must be 0 or1")
	}
	if e.Opts.ArchiveTune != nil {
		e.Opts.ArchiveTune(a)
	}
	e.PlatformCfg.Archive = a
}
