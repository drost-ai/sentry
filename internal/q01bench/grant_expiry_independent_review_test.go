package q01bench

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// Short real-time authorization test, not an aged retention/expiry witness.
func TestReviewExpiredSoleRawGrantHidesStillLiveEvidence(t *testing.T) {
	e := testenv.Start(t, testenv.Options{})
	resp, err := http.Post(e.GatewayURL()+"/api/exchange", "application/octet-stream", bytes.NewBufferString("still-live raw expiry authority control"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(err, resp.StatusCode)
	}
	id := e.WaitTransactions(1, 10*time.Second)[0]
	var issued contract.IssuedCredential
	if err := e.AdminClient().Do(context.Background(), "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "review-expiring-reader", Role: contract.RoleReader}, &issued); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(time.Second)
	grant := contract.GrantSpec{Principal: issued.Principal.PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{contract.CapRawRead}, ValidUntil: &until, Constraints: contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 1, MaxImpactFraction: .1, OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 600, MaxPredicateConditions: 4}}
	if err := e.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", grant, nil); err != nil {
		t.Fatal(err)
	}
	client := apiclient.New(e.PlatformURL(), issued.Token, nil)
	path := "/v1/evidence/" + id + "/access"
	var before contract.RawEvidence
	if err := client.Do(context.Background(), "POST", path, contract.RawAccessRequest{Reason: "control before grant expiration"}, &before); err != nil || !before.Verified {
		t.Fatal(err, before)
	}
	time.Sleep(max(0, time.Until(until.Add(30*time.Millisecond))))
	var hidden contract.RawEvidence
	err = client.Do(context.Background(), "POST", path, contract.RawAccessRequest{Reason: "control after grant expiration"}, &hidden)
	if apiclient.Code(err) != contract.ErrNotFound {
		t.Fatal("expired sole-target grant did not hide record", err)
	}
	op := operatorRun{client: client, grantUntil: &until}
	proofCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	_, proofErr := op.waitRecordExpiry(proofCtx, e.PlatformURL(), protectedEvidence{ID: id})
	cancel()
	if proofErr == nil {
		t.Fatal("expired-grant not_found was falsely credited as raw expiry")
	}
	fresh := time.Now().Add(time.Minute)
	grant.ValidUntil = &fresh
	if err := e.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", grant, nil); err != nil {
		t.Fatal(err)
	}
	var after contract.RawEvidence
	if err := client.Do(context.Background(), "POST", path, contract.RawAccessRequest{Reason: "control with restored authority"}, &after); err != nil || !after.Verified || recordDigest(before.Record) != recordDigest(after.Record) {
		t.Fatal("raw was not still live and exact", err)
	}
	t.Log("expired grant produced not_found while the same exact raw remained readable under fresh authority")
}
