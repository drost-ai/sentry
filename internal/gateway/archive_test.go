package gateway_test

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// E03-A18/A20 (SC-07) end to end: gateway traffic becomes locally durable
// and feeds detection at once (archive pending), then the archive commits
// it (remote_committed) without re-ingesting anything; health reports the
// archive. Runs with the local archive and the S3 adapter against the
// test-only protocol fixture.
func TestPlatformArchivesGatewayTraffic(t *testing.T) {
	for _, kind := range []string{"local", "s3"} {
		t.Run(kind, func(t *testing.T) {
			env := testenv.Start(t, testenv.Options{Archive: kind})
			for i := 0; i < 6; i++ {
				resp, err := http.Post(env.GatewayURL()+fmt.Sprintf("/upload?i=%d", i), "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("a"), 1000*i+1)))
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
			}
			ids := env.WaitObservations(6, 10*time.Second)
			if obs, _, _ := env.Store().Observation(ids[0]); obs.Durability.Archive != contract.ArchivePending && obs.Durability.Archive != contract.ArchiveCommitted {
				t.Fatalf("archive state at commit %s", obs.Durability.Archive)
			}
			env.WaitFor("archive commitment", 30*time.Second, func() bool {
				for _, id := range ids {
					if obs, _, _ := env.Store().Observation(id); obs.Durability.Archive != contract.ArchiveCommitted {
						return false
					}
				}
				return true
			})
			if n := len(env.Events(contract.EventObservationRecorded)); n < 6 {
				t.Fatalf("observations %d", n)
			}
			committed := 0
			for _, ev := range env.Events(contract.EventCustodyChanged) {
				if strings.Contains(string(ev.Data), `"remote_committed"`) {
					committed++
				}
			}
			if committed < 6 {
				t.Fatalf("custody events %d", committed)
			}
			var health contract.Health
			if err := env.AdminClient().Do(t.Context(), "GET", "/v1/health", nil, &health); err != nil {
				t.Fatal(err)
			}
			for _, c := range health.Components {
				if c.Component == "archive" && (c.Status != "ok" || !strings.Contains(c.Detail, kind+" adapter")) {
					t.Fatalf("archive health %+v", c)
				}
			}
		})
	}
}
