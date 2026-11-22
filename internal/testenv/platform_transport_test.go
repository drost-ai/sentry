package testenv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform"
)

// Delay delivery of the old server's EOF. This makes the idle-socket
// retirement observable independently of when the transport reads the FIN.
type delayedEOFConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *delayedEOFConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil && n == 0 {
		<-c.closed
	}
	return n, err
}

func (c *delayedEOFConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func TestFixturePlatformStopRetiresOnlyOwnedIdleSockets(t *testing.T) {
	a := Start(t, Options{NoGateway: true})
	b := Start(t, Options{NoGateway: true})
	dialed := make(chan *delayedEOFConn, 2)
	dialer := &net.Dialer{}
	a.platformFixtureTransport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		raw, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		conn := &delayedEOFConn{Conn: raw, closed: make(chan struct{})}
		dialed <- conn
		return conn, nil
	}
	get := func(c *http.Client, env *Env) httptrace.GotConnInfo {
		t.Helper()
		info := make(chan httptrace.GotConnInfo, 1)
		ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotConn: func(conn httptrace.GotConnInfo) { info <- conn }})
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, env.PlatformURL()+"/v1/whoami", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+env.AdminToken)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if _, err := io.Copy(io.Discard, resp.Body); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("whoami status %d, body error %v", resp.StatusCode, err)
		}
		return <-info
	}
	firstClient := a.FixturePlatformHTTPClient(5 * time.Second)
	secondClient := b.FixturePlatformHTTPClient(5 * time.Second)
	old := get(firstClient, a)
	oldConn := <-dialed
	t.Cleanup(func() { oldConn.Close() })
	if warmed := get(firstClient, a); !warmed.Reused || warmed.Conn != old.Conn {
		t.Fatal("first platform fixture connection was not warm and pooled")
	}
	other := get(secondClient, b)
	address := a.PlatformURL()
	a.StopPlatform()
	select {
	case <-oldConn.closed:
	default:
		t.Fatal("the fixture left its old idle socket open at stop")
	}
	if after := get(secondClient, b); !after.Reused || after.Conn != other.Conn {
		t.Fatal("stopping one platform retired a different fixture's socket")
	}
	a.StartPlatform()
	if a.PlatformURL() != address {
		t.Fatal("the fixture replaced its stable address")
	}
	if fresh := get(firstClient, a); fresh.Reused || fresh.Conn == old.Conn {
		t.Fatal("restart reused the old platform fixture connection")
	}
}

func TestExternalClientKeepsAmbiguousPostAndEarlierReceiptAcrossRestart(t *testing.T) {
	const route = "/v1/admin/principals"
	const drop = "X-Sentry-Fixture-Drop-Response"
	var handled, committedStatus atomic.Int32
	env := Start(t, Options{NoGateway: true, SetupPlatform: func(p *platform.Platform) {
		check := p.WrapHandler
		p.WrapHandler = func(underlying http.Handler) http.Handler {
			handler := check(underlying)
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != route || r.Header.Get(drop) != "yes" {
					handler.ServeHTTP(w, r)
					return
				}
				handled.Add(1)
				out := httptest.NewRecorder()
				handler.ServeHTTP(out, r)
				committedStatus.Store(int32(out.Code))
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Errorf("could not withhold committed reply: %v", err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				conn.Close()
			})
		}
	}})
	// This client is independent of Env's fixture transport throughout.
	external := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	t.Cleanup(external.CloseIdleConnections)
	request := func(method, path string, data []byte, loseResponse bool) (*http.Response, error) {
		t.Helper()
		req, err := http.NewRequest(method, env.PlatformURL()+path, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+env.AdminToken)
		req.Header.Set("Content-Type", "application/json")
		if loseResponse {
			req.Header.Set(drop, "yes")
		}
		return external.Do(req)
	}
	before := []byte(`{"name":"before-restart","role":"reader"}`)
	resp, err := request(http.MethodPost, route, before, false)
	if err != nil {
		t.Fatal(err)
	}
	var receipt contract.IssuedCredential
	decodeErr := json.NewDecoder(resp.Body).Decode(&receipt)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || decodeErr != nil || receipt.Principal.PrincipalID == "" {
		t.Fatalf("pre-restart write status %d, decode error %v", resp.StatusCode, decodeErr)
	}
	env.StopPlatform()
	env.StartPlatform()
	// An independently chosen read establishes readiness. The POST below
	// is issued once on the same client and has no HTTP idempotency key.
	resp, err = request(http.MethodGet, "/v1/whoami", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	_, readErr := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || readErr != nil {
		t.Fatalf("post-restart read status %d, body error %v", resp.StatusCode, readErr)
	}
	ambiguous := []byte(`{"name":"committed-without-reply","role":"reader"}`)
	resp, err = request(http.MethodPost, route, ambiguous, true)
	if resp != nil {
		resp.Body.Close()
	}
	if resp != nil || !errors.Is(err, io.EOF) || handled.Load() != 1 || committedStatus.Load() != http.StatusCreated {
		t.Fatalf("write did not remain ambiguous: response=%t error=%v handled=%d status=%d", resp != nil, err, handled.Load(), committedStatus.Load())
	}
	var list contract.PrincipalList
	if err := env.AdminClient().Do(context.Background(), http.MethodGet, route, nil, &list); err != nil {
		t.Fatal(err)
	}
	matched := map[string]int{}
	for _, p := range list.Principals {
		if p.PrincipalID == receipt.Principal.PrincipalID && p.Name == "before-restart" {
			matched["earlier"]++
		}
		if p.Name == "committed-without-reply" {
			matched["ambiguous"]++
		}
	}
	if matched["earlier"] != 1 || matched["ambiguous"] != 1 {
		t.Fatalf("independent durable readback: %v", matched)
	}
}
