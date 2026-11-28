package console_test

import (
	"context"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/console"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// startStack runs a real platform, gateway and sample upstream in this
// process, configures the demo target and gives the reader principal the
// grant the console needs.
func startStack(t *testing.T) *testenv.Env {
	t.Helper()
	env := testenv.Start(t, testenv.Options{})
	ctx := context.Background()
	admin := env.AdminClient()
	if err := admin.Do(ctx, "PUT", "/v1/admin/targets/demo-web", contract.TargetConfig{
		Format: contract.FormatTargetConfig, Target: "demo-web",
		Routes: []contract.RouteDef{{ID: "api", Op: "prefix", Path: "/api/"}, {ID: "search", Op: "exact", Path: "/api/search"},
			{ID: "docs", Op: "prefix", Path: "/docs/"}, {ID: "home", Op: "exact", Path: "/"}},
		ProtectedRoutes:  []contract.RouteDef{{ID: "health", Op: "exact", Path: "/healthz"}},
		SafeValueHeaders: []string{"content-type"},
		Limits:           contract.TargetLimits{MaxActiveControls: 8, MaxActionsPerHour: 60, MaxTotalImpactFraction: 0.5, MinBaselineSamples: 3, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 3600, MaxBaselineSamples: 5000},
		// The platform's verification probes go through the gateway.
		Samples: []contract.CanarySample{}, ProbeBaseURL: env.GatewayURL(), CaptureFailure: contract.CaptureAvailabilityPreferred,
	}, nil); err != nil {
		t.Fatalf("configure target: %v", err)
	}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", contract.GrantSpec{
		Principal: env.Principals["reader"].PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapRawRead},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 3600, MaxConcurrentActions: 3, MaxActionsPerHour: 30, MaxImpactFraction: 0.25,
			OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 6},
	}, nil); err != nil {
		t.Fatalf("grant the console's reader: %v", err)
	}
	return env
}

// clientFrom returns an HTTP client whose connections leave from one
// loopback address, so the gateway sees distinct sources.
func clientFrom(local string) *http.Client {
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}, Timeout: 5 * time.Second}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: dialer.DialContext, DisableKeepAlives: true}}
}

// TestDemoStack is a development harness, not a test. With
// SENTRY_CONSOLE_DEMO set to a listen address it serves the console there on
// top of a real in-process stack, sends steady traffic from several sources
// and a probe-then-injection attack every 40 seconds, and stops after
// SENTRY_CONSOLE_DEMO_SECONDS (default 120). With SENTRY_CONSOLE_DEMO_AGENT
// set to a directory, an agent can join it. No agent runs here: the attack is
// detected and escalated but not contained.
func TestDemoStack(t *testing.T) {
	listen := os.Getenv("SENTRY_CONSOLE_DEMO")
	if listen == "" {
		t.Skip("set SENTRY_CONSOLE_DEMO=host:port to serve the demo stack")
	}
	seconds, _ := strconv.Atoi(os.Getenv("SENTRY_CONSOLE_DEMO_SECONDS"))
	if seconds <= 0 {
		seconds = 120
	}
	env := startStack(t)
	// With SENTRY_CONSOLE_DEMO_AGENT set to a directory, a real agent can
	// join: the defender principal is granted simulated blocks by source, and
	// the platform's address and that principal's token are written there.
	if dir := os.Getenv("SENTRY_CONSOLE_DEMO_AGENT"); dir != "" {
		if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", contract.GrantSpec{
			Principal: env.Principals["defender"].PrincipalID, Targets: []string{"demo-web"}, Modes: []string{"simulate"},
			Capabilities: []string{contract.CapRawRead, contract.CapAssessmentSubmit, contract.CapActionPreview, contract.CapRequestDeny, contract.CapSourcePredicate},
			Constraints: contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 3, MaxActionsPerHour: 30, MaxImpactFraction: 0.3,
				OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 1800, MaxPredicateConditions: 6},
		}, nil); err != nil {
			t.Fatalf("grant the agent: %v", err)
		}
		for name, value := range map[string]string{"platform-url": env.PlatformURL(), "defender-token": env.Tokens["defender"]} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(value+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds)*time.Second)
	defer cancel()

	state := console.NewState("demo-web", nil)
	follower := &console.Follower{API: env.Client("reader"), Target: "demo-web", State: state, Reveal: console.RevealIncident, Logf: t.Logf}
	followed := make(chan struct{})
	go func() { follower.Run(ctx); close(followed) }()

	listener, err := net.Listen("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	views := &console.Pages{API: env.Client("reader"), Target: "demo-web", State: state, Admin: env.AdminClient(), Version: "demo"}
	server := &http.Server{Handler: (&console.Server{State: state, Pages: views}).Handler(), ReadHeaderTimeout: 10 * time.Second}
	go server.Serve(listener)
	fmt.Fprintf(os.Stderr, "demo console on http://%s for %d s\n", listener.Addr(), seconds)

	send := func(client *http.Client, pathAndQuery string) {
		resp, err := client.Get(env.GatewayURL() + pathAndQuery)
		if err != nil {
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	visitors := []*http.Client{clientFrom("127.0.0.11"), clientFrom("127.0.0.12"), clientFrom("127.0.0.13"), clientFrom("127.0.0.14")}
	pages := []string{"/", "/pricing", "/api/plans", "/api/session", "/docs/getting-started", "/blog", "/api/search?q=running+shoes", "/favicon.ico"}
	traffic := make(chan struct{})
	go func() {
		defer close(traffic)
		rng := rand.New(rand.NewSource(1))
		for ctx.Err() == nil {
			send(visitors[rng.Intn(len(visitors))], pages[rng.Intn(len(pages))])
			time.Sleep(time.Duration(300+rng.Intn(500)) * time.Millisecond)
		}
	}()
	attacker := clientFrom("127.0.0.66")
	probes := []string{"/.env", "/.git/config", "/wp-config.php", "/server-status", "/.ssh/id_rsa", "/config.php.bak"}
	injections := []string{"/api/search?q=%27%20OR%201%3D1--", "/api/search?q=1%20UNION%20SELECT%20name%2Cpass%20FROM%20users", "/api/items?id=1%3BDROP%20TABLE%20items--"}
	attack := make(chan struct{})
	go func() {
		defer close(attack)
		pause := func(d time.Duration) bool {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(d):
				return true
			}
		}
		for pause(8 * time.Second) {
			for _, p := range probes {
				send(attacker, p)
				pause(400 * time.Millisecond)
			}
			for i := 0; i < 6 && ctx.Err() == nil; i++ {
				send(attacker, injections[i%len(injections)])
				pause(700 * time.Millisecond)
			}
			if !pause(32 * time.Second) {
				return
			}
		}
	}()

	<-ctx.Done()
	<-traffic
	<-attack
	<-followed
	server.Close()
}
