package gateway_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/gatewayconfig"
	"github.com/drost-ai/sentry/internal/testenv"
)

// An upstream that answers a list sorted by a column name, refuses a sort key
// it does not know, and fails on one that breaks its query.
func sortingUpstream() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		switch r.URL.Query().Get("sort") {
		case "name", "created_at":
			w.WriteHeader(http.StatusOK)
		case "nosuch":
			w.WriteHeader(http.StatusBadRequest)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
}

func statusOf(t *testing.T, url string) int {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// Route shapes are the requests a gateway saw, an attacker's among them. What
// the gateway can say of who sent a value is how the request was answered.
func TestFieldShapesSayHowTheRequestsWereAnswered(t *testing.T) {
	up := sortingUpstream()
	defer up.Close()
	env := testenv.Start(t, testenv.Options{
		FailurePolicy: contract.CaptureAvailabilityPreferred, CaptureMode: gatewayconfig.CaptureModeHitOnly, UpstreamOverride: up.URL,
	})
	for query, want := range map[string]int{"sort=name": 200, "sort=created_at": 200, "sort=nosuch": 400, "sort=name%20desc%2C%28select%201%29": 500} {
		if got := statusOf(t, env.GatewayURL()+"/api/items?"+query); got != want {
			t.Fatalf("GET /api/items?%s: %d, want %d", query, got, want)
		}
	}
	snap := gateway.AggregateRouteShapes("demo-web", env.Gateway.Capture.RecentShapes(128))
	if err := snap.Validate(); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if len(snap.Routes) != 1 || snap.Routes[0].CanonicalPath != "/api/items" || len(snap.Routes[0].FieldShapes) != 1 {
		t.Fatalf("routes: %+v", snap.Routes)
	}
	route, sort := snap.Routes[0], snap.Routes[0].FieldShapes[0]
	if route.TotalSeen != 4 || route.Status2xx != 2 || route.Status4xx != 1 || route.Status5xx != 1 {
		t.Fatalf("route counts: %+v", route)
	}
	// Four values were seen and two of them were identifiers. Without the answers that reads as a field
	// that takes punctuation; with them, as a field whose every accepted value was an identifier.
	if sort.Location != "query" || sort.Name != "sort" || sort.Seen != 4 || sort.Answered2xx != 2 || sort.Answered4xx != 1 || sort.Answered5xx != 1 {
		t.Fatalf("field shape: %+v", sort)
	}
	if sort.Identifier != 3 || sort.HasSpace != 1 {
		t.Fatalf("field shape classes: %+v", sort)
	}
}

// A tester's requests are not what the application's users send. Where the
// operator names the tester's address, its requests are served as any other
// and left out of the shapes.
func TestATestersRequestsAreLeftOutOfRouteShapes(t *testing.T) {
	up := sortingUpstream()
	defer up.Close()
	env := testenv.Start(t, testenv.Options{
		FailurePolicy: contract.CaptureAvailabilityPreferred, CaptureMode: gatewayconfig.CaptureModeHitOnly, UpstreamOverride: up.URL,
		ShapeExcludeSources: []string{"127.0.0.0/24"},
	})
	if got := statusOf(t, env.GatewayURL()+"/api/items?sort=name"); got != 200 {
		t.Fatalf("an excluded source is still served: %d", got)
	}
	if got := statusOf(t, env.GatewayURL()+"/api/items?sort=price"); got != 500 {
		t.Fatalf("an excluded source is still served: %d", got)
	}
	if env.Gateway.Capture.Stats.PassedUncaptured.Load() != 2 {
		t.Fatalf("both requests should have passed uncaptured: %d", env.Gateway.Capture.Stats.PassedUncaptured.Load())
	}
	if shapes := env.Gateway.Capture.RecentShapes(128); len(shapes) != 0 {
		t.Fatalf("the tester's requests are in the shapes: %+v", shapes)
	}
}

func TestShapeExcludeSourcesAreValidated(t *testing.T) {
	for source, ok := range map[string]bool{"203.0.113.7": true, "203.0.113.0/24": true, "2001:db8::1": false, "0.0.0.0/0": false, "tester": false} {
		cfg := gatewayconfig.Config{ShapeExcludeSources: []string{source}}
		err := cfg.ValidateShapeExcludeSources()
		if (err == nil) != ok {
			t.Fatalf("shape_exclude_sources %q: err=%v, want ok=%v", source, err, ok)
		}
	}
}
