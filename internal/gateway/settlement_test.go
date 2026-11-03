package gateway_test

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/testenv"
)

func TestGatewaySettlesDeliveredEvidenceThroughPublicAPI(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	for i := 0; i < 3; i++ {
		r, err := client.Post(env.GatewayURL()+"/upload", "application/octet-stream", strings.NewReader("settlement"))
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
		if r.StatusCode != 200 {
			t.Fatalf("traffic status %d", r.StatusCode)
		}
	}
	ids := env.WaitTransactions(3, 10*time.Second)
	env.WaitFor("producer replay floor", 8*time.Second, func() bool {
		state, err := env.Client("gw-1-producer").ProducerState(t.Context())
		if err != nil {
			return false
		}
		for _, e := range state.Epochs {
			if e.Epoch == env.Gateway.Spool.Epoch() && e.ReplayFloor >= 3 {
				return true
			}
		}
		return false
	})
	for _, id := range ids {
		if err := env.Store().VerifyRecord(id); err != nil {
			t.Fatalf("settlement changed evidence: %v", err)
		}
	}
}
