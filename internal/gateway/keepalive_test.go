package gateway_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/testenv"
)

// A denied request whose body ends exactly at the deny drain limit: the
// drain stops at the limit with the body complete, and the client keeps the
// connection. net/http has started its own background read by then; a read
// deadline left by the gateway failed that read, which canceled the
// connection's context, and every later request on the connection was
// answered with a Sentry 502 (upstream_unavailable, context canceled).
func TestDrainedDenyKeepsTheConnectionUsable(t *testing.T) {
	e := enforcementEnv(t, testenv.Options{GatewayLimits: gateway.Limits{DenyDrainBytes: 2000}})
	a := e.act(t, contract.ActionRequestDeny, contract.ModeEnforce, 600, markerDeny(), nil)
	e.waitState(t, a.ActionID, contract.StateVerified)
	conn, err := net.Dial("tcp", e.env.GatewayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(conn)
	body := bytes.Repeat([]byte("d"), 2000)
	for i, scanner := range []bool{true, false, false} {
		extra := ""
		if scanner {
			extra = "X-Synthetic-Scanner: 1\r\n"
		}
		fmt.Fprintf(conn, "POST /api/search HTTP/1.1\r\nHost: demo-web.example\r\nContent-Length: %d\r\n%s\r\n", len(body), extra)
		conn.Write(body)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		want := 200
		if scanner {
			want = 403
		}
		if resp.StatusCode != want || resp.Close {
			t.Fatalf("request %d on the kept-alive connection: %d close=%v %q, want %d", i, resp.StatusCode, resp.Close, got, want)
		}
	}
	if n := e.env.Gateway.Capture.Stats.CanceledArrivals.Load(); n != 0 {
		t.Fatalf("%d requests arrived on a canceled connection", n)
	}
}

// A request that arrives on a connection whose context net/http already
// canceled is still served (its client has just sent it), and the
// connection is closed after it.
func TestCanceledArrivalIsServedAndClosesTheConnection(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest("GET", "/api/items/7", nil).WithContext(ctx)
	req.Host = "demo-web.example"
	req.Header.Set("X-Fixture-Marker", "canceled-arrival")
	rec := httptest.NewRecorder()
	env.Gateway.Capture.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Header().Get("Connection") != "close" {
		t.Fatalf("status %d connection %q body %q", rec.Code, rec.Header().Get("Connection"), rec.Body.String())
	}
	if len(env.Received("canceled-arrival")) != 1 {
		t.Fatal("request did not reach the upstream")
	}
	if n := env.Gateway.Capture.Stats.CanceledArrivals.Load(); n != 1 {
		t.Fatalf("canceled arrivals %d", n)
	}
	_, r := lastRecord(t, env, 1)
	if !slices.Contains(r.HTTP.Response.Modifications, "connection_close_after_canceled_arrival") || r.HTTP.Response.Status != 200 {
		t.Fatalf("record response %+v modifications %v", r.HTTP.Response.Status, r.HTTP.Response.Modifications)
	}
}
