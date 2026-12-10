package testenv

import (
	"context"
	"log/slog"
	"net"
	"path/filepath"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/seal"
)

// ExtraGateway is an additional, separately identified gateway for the same
// target (E02 two-gateway fixture): its own producer and executor
// principals, state directory and spool key, sharing the platform, probe
// key and upstream fixture.
type ExtraGateway struct {
	Name     string
	Cfg      *gateway.Config
	Gateway  *gateway.Gateway
	Addr     string
	Logs     *SyncBuffer
	Executor contract.Principal
	env      *Env
	stop     func()
}

// URL is the gateway's base URL.
func (g *ExtraGateway) URL() string { return "http://" + g.Addr }

// AddGateway provisions and starts another gateway named name (a producer
// name such as "gw-2"). mutate, when set, adjusts its configuration.
func (e *Env) AddGateway(name string, mutate func(*gateway.Config)) *ExtraGateway {
	e.T.Helper()
	admin := e.AdminClient()
	g := &ExtraGateway{Name: name, env: e}
	for _, p := range []contract.CreatePrincipalRequest{
		{Name: name + "-producer", Role: contract.RoleProducer, Target: Target, Producer: name},
		{Name: name + "-executor", Role: contract.RoleExecutor, Target: Target},
	} {
		var issued contract.IssuedCredential
		if err := admin.Do(context.Background(), "POST", "/v1/admin/principals", p, &issued); err != nil {
			e.T.Fatalf("provision %s: %v", p.Name, err)
		}
		e.Tokens[p.Name], e.Principals[p.Name] = issued.Token, issued.Principal
		writeSecret(e.T, filepath.Join(e.Dir, "secrets", p.Name+".token"), issued.Token)
		if p.Role == contract.RoleExecutor {
			g.Executor = issued.Principal
		}
	}
	if _, err := seal.GenerateKeyFile(filepath.Join(e.Dir, "secrets", name+"-spool.key"), name+"-spool.key"); err != nil {
		e.T.Fatal(err)
	}
	g.Cfg = &gateway.Config{
		Format: gateway.ConfigFormat, Installation: Installation, Target: Target, Producer: name,
		Listen: "127.0.0.1:18000", Upstream: "http://" + e.FixtureAddr, PlatformURL: e.PlatformURL(), StateDir: name + "-state",
		SpoolKeyFile: "secrets/" + name + "-spool.key", ProducerTokenFile: "secrets/" + name + "-producer.token",
		ExecutorTokenFile: "secrets/" + name + "-executor.token", ProbeKeyFile: "secrets/probe.key",
		CaptureFailurePolicy: e.Opts.FailurePolicy, CaptureMode: e.Opts.CaptureMode, Limits: e.Opts.GatewayLimits,
	}
	if mutate != nil {
		mutate(g.Cfg)
	}
	g.Cfg.SetDir(e.Dir)
	if err := g.Cfg.Validate(); err != nil {
		e.T.Fatal(err)
	}
	g.Start()
	e.T.Cleanup(g.Stop)
	return g
}

// Start (re)starts the gateway on its previous address and state.
func (g *ExtraGateway) Start() {
	e := g.env
	e.T.Helper()
	g.Logs = &SyncBuffer{}
	gw, err := gateway.Open(g.Cfg, gateway.Options{Logger: slog.New(slog.NewJSONHandler(g.Logs, nil))})
	if err != nil {
		e.T.Fatal(err)
	}
	var lns []net.Listener
	for range g.Cfg.ListenerConfigs() {
		addr := ""
		if len(lns) == 0 {
			addr = g.Addr
		}
		ln := listenStable(e.T, addr)
		if len(lns) == 0 {
			g.Addr = ln.Addr().String()
		}
		lns = append(lns, ln)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		gw.Serve(ctx, lns...)
		close(done)
	}()
	g.Gateway = gw
	g.stop = func() {
		cancel()
		<-done
		gw.Close()
	}
}

// Stop stops the gateway gracefully (a no-op when stopped).
func (g *ExtraGateway) Stop() {
	if g.Gateway != nil {
		if n := g.Gateway.Capture.Stats.InvalidRecords.Load(); n > 0 {
			g.env.T.Errorf("gateway %s sealed %d records that failed its contract self-check:\n%s", g.Name, n, g.Logs.String())
		}
	}
	if g.stop != nil {
		g.env.watchStop("gateway "+g.Name, g.stop)
		g.stop = nil
	}
}

// Members returns a gateway membership naming the primary gateway (gw-1)
// and the given extra gateways, each with its own probe URL.
func (e *Env) Members(generation uint64, extra ...*ExtraGateway) contract.GatewayMembership {
	m := contract.GatewayMembership{Format: contract.FormatGatewayMembership, Target: Target, Generation: generation,
		Gateways: []contract.GatewayMember{{Name: Producer, Executor: e.Principals["gw-1-executor"].PrincipalID, ProbeBaseURL: strings.TrimSuffix(e.GatewayURL(), "/")}}}
	for _, g := range extra {
		m.Gateways = append(m.Gateways, contract.GatewayMember{Name: g.Name, Executor: g.Executor.PrincipalID, ProbeBaseURL: g.URL()})
	}
	return m
}
