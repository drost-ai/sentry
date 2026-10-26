package gateway_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// PF-12 LEAD-07: bytes the listener accepts are stored exactly. A non-UTF-8
// header value, request target and trailer reach the evidence unchanged
// (obs-text is valid HTTP/1), the public raw-evidence JSON carries them in
// opaque_values beside a text projection, and capture is complete.
func TestOpaqueHeaderBytesRemainExact(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	rawRequest(t, env.GatewayAddr, func(c net.Conn) {
		fmt.Fprintf(c, "GET /api/echo?q=%s HTTP/1.1\r\nHost: demo.example\r\nX-Review-Obs: a%sb\r\nX-Fixture-Marker: opaque-1\r\nConnection: close\r\n\r\n", "\xff", "\xfe")
	})
	rawRequest(t, env.GatewayAddr, func(c net.Conn) {
		fmt.Fprintf(c, "POST /upload HTTP/1.1\r\nHost: demo.example\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\nX-T: z%sz\r\n\r\n", "\xfd")
	})
	ids := env.WaitTransactions(2, 15e9)
	first, second := record(t, env, ids[0]), record(t, env, ids[1])
	if got := first.HTTP.Request.Headers["X-Review-Obs"]; len(got) != 1 || got[0] != "a\xfeb" {
		t.Fatalf("accepted header bytes became %x", got)
	}
	if first.HTTP.Request.RequestURI != "/api/echo?q=\xff" {
		t.Fatalf("request target became %x", first.HTTP.Request.RequestURI)
	}
	if got := second.HTTP.Request.Trailers["X-T"]; len(got) != 1 || got[0] != "z\xfdz" {
		t.Fatalf("trailer bytes became %x", got)
	}
	if first.Completeness.Status != contract.CompletenessComplete {
		t.Fatalf("completeness %s", first.Completeness.Status)
	}
	// A raw reader gets the exact bytes through the public JSON.
	var raw struct {
		Record struct {
			HTTP struct {
				Request struct {
					Headers map[string][]string    `json:"headers"`
					Opaque  []contract.OpaqueValue `json:"opaque_values"`
				} `json:"request"`
			} `json:"http"`
		} `json:"record"`
	}
	spec := contract.GrantSpec{Principal: env.Principals["reader"].PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapRawRead},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 60, OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 60, MaxPredicateConditions: 1}}
	if err := env.AdminClient().Do(t.Context(), "POST", "/v1/admin/grants", spec, nil); err != nil {
		t.Fatal(err)
	}
	if err := env.Client("reader").Do(t.Context(), "POST", "/v1/evidence/"+ids[0]+"/access", contract.RawAccessRequest{Reason: "opaque byte check"}, &raw); err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, o := range raw.Record.HTTP.Request.Opaque {
		b, _ := base64.StdEncoding.DecodeString(o.Base64)
		found[o.Field+":"+o.Name] = string(b)
	}
	if found["header:X-Review-Obs"] != "a\xfeb" || found["request_uri:"] != "/api/echo?q=\xff" || raw.Record.HTTP.Request.Headers["X-Review-Obs"][0] != "a\ufffdb" {
		data, _ := json.Marshal(raw)
		t.Fatalf("public raw evidence: %s", data)
	}
}
