package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/bits"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/capture"
)

func observationTestConfig(dir, upstream string) Config {
	return Config{Format: ConfigFormat, Installation: "test", Target: "sizing", Producer: "gateway",
		Listen: "127.0.0.1:18000", Upstream: upstream, Activation: ActivationObserving,
		CaptureFailurePolicy: contract.CaptureAvailabilityPreferred,
		Observation:          &ObservationConfig{ReportDir: filepath.Join(dir, "minutes"), RouteID: "fixed-upstream"}}
}

func fixedObservationLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func savedObservation(t *testing.T, dir string, at time.Time) observationMinute {
	t.Helper()
	path := filepath.Join(dir, fmt.Sprintf("minute-%04d.json", at.Unix()/60%observationMinuteSlots))
	var report observationMinute
	if err := readObservationFile(path, &report); err != nil {
		t.Fatal(err)
	}
	return report
}

func waitForSavedObservation(t *testing.T, dir string, at time.Time) {
	t.Helper()
	path := filepath.Join(dir, fmt.Sprintf("minute-%04d.json", at.Unix()/60%observationMinuteSlots))
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := os.Stat(path)
		if err == nil {
			return
		}
		if !errors.Is(err, os.ErrNotExist) || time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestObservationMinuteCountsBoundedCardinalityAndQuietMinutes(t *testing.T) {
	cfg := observationTestConfig(t.TempDir(), "http://127.0.0.1:1")
	base := time.Unix(1_800_000_000, 0).UTC()
	var second atomic.Int64
	now := func() time.Time { return base.Add(time.Duration(second.Load()) * time.Second) }
	observer, err := openObservation(&cfg, fixedObservationLogger(), now)
	if err != nil {
		t.Fatal(err)
	}
	handler := observer.observeHTTP(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if _, err := io.Copy(io.Discard, req.Body); err != nil {
			t.Error(err)
		}
		io.WriteString(w, "1234567")
	}))
	const count = 512
	for i := 0; i < count; i++ {
		second.Store(int64(i / 256))
		req := httptest.NewRequest(fmt.Sprintf("METHOD%d", i), fmt.Sprintf("http://host%d/path-%d?distinct=%d", i, i, i),
			strings.NewReader("1234"))
		req.Header.Set("Cookie", fmt.Sprintf("vary=%d", i))
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
	observationSeconds(observer, &second, 2, 120)
	// Two minute boundaries. The middle minute contains explicit zero
	// arrivals, distinguishing a quiet minute from an absent report.
	if err := observer.close(); err != nil {
		t.Fatal(err)
	}
	report := savedObservation(t, cfg.Observation.ReportDir, base)
	if report.Scope.Route != "fixed-upstream" || !report.Partial || report.Sessions != 1 ||
		report.RequestsBySecond[0] != 256 || report.RequestsBySecond[1] != 256 || len(report.Buckets) != 3 {
		t.Fatal("first bounded minute did not reflect independent starts and configured route")
	}
	for protocol, methods := range report.Buckets {
		if len(methods) != 3 {
			t.Fatal("request cardinality changed the fixed method buckets")
		}
		for method, entry := range methods {
			if protocol == 0 && method == 2 {
				if entry.Exchanges != count || entry.RequestBytes != 4*count || entry.ResponseBytes != 7*count ||
					entry.RequestHistogram[bits.Len(4)] != count || entry.ResponseHistogram[bits.Len(7)] != count {
					t.Fatalf("fixed unknown-method bucket differed from independent bytes/spans: %+v", entry)
				}
			} else if entry.Exchanges != 0 {
				t.Fatal("arbitrary request dimensions created an extra bucket")
			}
		}
	}
	quiet := savedObservation(t, cfg.Observation.ReportDir, base.Add(time.Minute))
	if quiet.Partial || quiet.HeartbeatGapNS != 0 || quiet.RequestsBySecond != [60]uint64{} || quiet.Buckets != [3][3]observationBucket{} {
		t.Fatal("quiet complete minute was unavailable or incorrectly counted")
	}
	t.Log("G10 512 distinct methods, hosts, paths and queries stayed within one fixed bucket; exact bytes, histogram and quiet minute passed")
}

func TestObservationWallClockRegressionPreservesTrafficInPartialBucket(t *testing.T) {
	cfg := observationTestConfig(t.TempDir(), "http://127.0.0.1:1")
	base := time.Unix(1_800_000_000, 0).UTC()
	var seconds atomic.Int64
	now := func() time.Time { return base.Add(time.Duration(seconds.Load()) * time.Second) }
	r, err := openObservation(&cfg, fixedObservationLogger(), now)
	if err != nil {
		t.Fatal(err)
	}
	observationSeconds(r, &seconds, 1, 61)
	seconds.Store(59)
	r.observeHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "reply")
	})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	observationSeconds(r, &seconds, 62, 120)
	if err := r.close(); err != nil {
		t.Fatal(err)
	}
	previous := savedObservation(t, cfg.Observation.ReportDir, base)
	current := savedObservation(t, cfg.Observation.ReportDir, base.Add(time.Minute))
	if previous.RequestsBySecond[59] != 0 || !current.Partial || current.ClockRegressions == 0 ||
		current.RequestsBySecond[1] != 1 || current.Buckets[0][0].Exchanges != 1 || current.Buckets[0][0].ResponseBytes != 5 {
		t.Fatal("clock regression lost traffic or reopened the sealed minute")
	}
}

func TestObservationLegacySameMinuteMergeKeepsCountsWithPartialCoverage(t *testing.T) {
	dir := t.TempDir()
	at := time.Unix(1_800_000_000, 0)
	scope := observationScope{Installation: "test", Target: "sizing", Route: "fixed-upstream"}
	legacy := observationMinute{Format: observationLegacyFormat, Activation: ActivationObserving, Scope: scope, Minute: at.Unix(), Sessions: 1}
	legacy.RequestsBySecond[0] = 2
	if err := writeObservationMinute(dir, legacy); err != nil {
		t.Fatal(err)
	}
	newReport := observationMinute{Format: observationFormat, Activation: ActivationObserving, Scope: scope, Minute: at.Unix(), Sessions: 1,
		HeartbeatGapNS: uint64(3 * time.Second)}
	newReport.RequestsBySecond[0] = 1
	if err := writeObservationMinute(dir, newReport); err != nil {
		t.Fatal(err)
	}
	report := savedObservation(t, dir, at)
	if report.Format != observationFormat || !report.Partial || report.Sessions != 2 || report.RequestsBySecond[0] != 3 ||
		report.HeartbeatGapNS != newReport.HeartbeatGapNS {
		t.Fatal("legacy report lost its counts or gained qualified coverage")
	}
}

func observationSeconds(r *observationRecorder, clock *atomic.Int64, first, last int64) {
	for second := first; second <= last; second++ {
		clock.Store(second)
		r.mu.Lock()
		r.advance(r.now())
		r.mu.Unlock()
	}
}

func TestObservationHeartbeatGapInvalidatesBothMinutesWithoutLosingTraffic(t *testing.T) {
	for _, tc := range []struct {
		name    string
		resume  int64
		missing uint64
	}{
		{"adjacent minutes", 119, 0},
		{"one skipped minute", 179, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := observationTestConfig(t.TempDir(), "http://127.0.0.1:1")
			base := time.Unix(1_800_000_000, 0).UTC()
			var clock atomic.Int64
			now := func() time.Time { return base.Add(time.Duration(clock.Load()) * time.Second) }
			r, err := openObservation(&cfg, fixedObservationLogger(), now)
			if err != nil {
				t.Fatal(err)
			}
			observationSeconds(r, &clock, 1, 60)
			// Give the writer time to handle the startup minute before
			// moving the clock again. The test advances minutes instantly.
			waitForSavedObservation(t, cfg.Observation.ReportDir, base)
			handler := r.observeHTTP(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				n, err := io.Copy(io.Discard, req.Body)
				if err != nil || n != 4 {
					t.Error("request body was not forwarded intact")
				}
				io.WriteString(w, "reply")
			}))
			ends := []int64{61, 60 + tc.resume}
			for _, at := range ends {
				clock.Store(at)
				handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", strings.NewReader("body")))
			}
			nextMinute := (ends[1]/60 + 1) * 60
			observationSeconds(r, &clock, ends[1]+1, nextMinute)
			if err := r.close(); err != nil {
				t.Fatal(err)
			}
			for i, at := range ends {
				report := savedObservation(t, cfg.Observation.ReportDir, base.Add(time.Duration(at)*time.Second))
				if !report.Partial || report.PriorMissingMinutes != uint64(i)*tc.missing || report.HeartbeatGapNS != uint64(59*time.Second) {
					t.Errorf("at %ds: coverage partial=%t, skipped minutes=%d, gap=%dns", at, report.Partial, report.PriorMissingMinutes, report.HeartbeatGapNS)
				}
				bucket := report.Buckets[0][1]
				if report.RequestsBySecond[at%60] != 1 || bucket.Exchanges != 1 || bucket.RequestBytes != 4 || bucket.ResponseBytes != 5 ||
					bucket.RequestHistogram[bits.Len(4)] != 1 || bucket.ResponseHistogram[bits.Len(5)] != 1 {
					t.Errorf("at %ds: traffic changed across a coverage gap", at)
				}
			}
		})
	}
}

type observationTestTransport func(*http.Request) (*http.Response, error)

func (f observationTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestObservationRealUpstreamFailoverAttemptNumberAndWriteSafety(t *testing.T) {
	for _, afterWrite := range []bool{false, true} {
		name := "dial refusal"
		if afterWrite {
			name = "failure after write"
		}
		t.Run(name, func(t *testing.T) {
			method, requestBody := http.MethodGet, ""
			if afterWrite {
				method, requestBody = http.MethodPost, "one synthetic POST"
			}
			seen := make(chan string, 2)
			upstream := func(abort bool) *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					body, err := io.ReadAll(req.Body)
					if err != nil || string(body) != requestBody {
						t.Error("upstream received an incomplete request")
					}
					seen <- req.Header.Get(capture.AttemptHeader)
					if abort {
						panic(http.ErrAbortHandler)
					}
					io.WriteString(w, "ok")
				}))
			}
			good := upstream(false)
			defer good.Close()
			var badAddress string
			if afterWrite {
				bad := upstream(true)
				defer bad.Close()
				badAddress = bad.Listener.Addr().String()
			} else {
				ln, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				badAddress = ln.Addr().String()
				ln.Close()
			}
			dir := t.TempDir()
			cfg := observationTestConfig(dir, good.URL)
			cfg.Format, cfg.Listen = ConfigFormatV2, ""
			cfg.Listeners = []ListenerConfig{{ID: "edge", Kind: contract.ListenerDirect, Listen: "127.0.0.1:18000"}}
			cfg.EndpointsFile = filepath.Join(dir, "endpoints.json")
			snapshot := contract.EndpointSnapshot{Format: contract.FormatEndpointSnapshot, Target: cfg.Target,
				Source: "static", Revision: 1, GeneratedAt: time.Now().UTC(), Endpoints: []contract.Endpoint{
					{ID: "healthy", Address: good.Listener.Addr().String(), Ready: true},
					{ID: "first", Address: badAddress, Ready: true},
				}}
			data, err := json.Marshal(snapshot)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfg.EndpointsFile, data, 0600); err != nil {
				t.Fatal(err)
			}
			base := &http.Transport{}
			defer base.CloseIdleConnections()
			attempts := make(chan string, 2)
			g, err := Open(&cfg, Options{Logger: fixedObservationLogger(), Transport: observationTestTransport(func(req *http.Request) (*http.Response, error) {
				attempts <- req.Header.Get(capture.AttemptHeader)
				return base.RoundTrip(req)
			})})
			if err != nil {
				t.Fatal(err)
			}
			defer g.Close()
			server := httptest.NewServer(g.Handler())
			defer server.Close()
			req, err := http.NewRequestWithContext(t.Context(), method, server.URL, strings.NewReader(requestBody))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			var sent, received []string
			for len(attempts) > 0 {
				sent = append(sent, <-attempts)
			}
			for len(seen) > 0 {
				received = append(received, <-seen)
			}
			if afterWrite {
				if resp.StatusCode != 502 || strings.Join(sent, ",") != "1" || strings.Join(received, ",") != "1" {
					t.Fatalf("written POST retried or returned wrong result: status %d, attempts %v, received %v", resp.StatusCode, sent, received)
				}
			} else if resp.StatusCode != 200 || strings.Join(sent, ",") != "1,2" || strings.Join(received, ",") != "2" {
				t.Fatalf("dial failover: status %d, attempts %v, received %v", resp.StatusCode, sent, received)
			}
		})
	}
}

func TestObservationSameMinuteRestartMergesPartialAggregates(t *testing.T) {
	cfg := observationTestConfig(t.TempDir(), "http://127.0.0.1:1")
	at := time.Unix(1_800_000_001, 0)
	now := func() time.Time { return at }
	for i := 0; i < 2; i++ {
		observer, err := openObservation(&cfg, fixedObservationLogger(), now)
		if err != nil {
			t.Fatal(err)
		}
		if second, err := openObservation(&cfg, fixedObservationLogger(), now); err == nil {
			second.close()
			t.Fatal("overlapping observer claimed one report directory")
		}
		rec := httptest.NewRecorder()
		observer.observeHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, "response")
		})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if err := observer.close(); err != nil {
			t.Fatal(err)
		}
	}
	report := savedObservation(t, cfg.Observation.ReportDir, at)
	if report.Sessions != 2 || !report.Partial || report.RequestsBySecond[1] != 2 ||
		report.Buckets[0][0].Exchanges != 2 || report.Buckets[0][0].ResponseBytes != 16 {
		t.Fatal("same-minute restart hid either partial session")
	}
	configConflict := cfg
	configConflict.Target = "other"
	if second, err := openObservation(&configConflict, fixedObservationLogger(), now); err == nil {
		second.close()
		t.Fatal("unrelated installation scope adopted observation history")
	}
}

func TestObservationStreamsCountInTheirCompletionMinute(t *testing.T) {
	cfg := observationTestConfig(t.TempDir(), "http://127.0.0.1:1")
	base := time.Unix(1_800_000_000, 0).UTC()
	var seconds atomic.Int64
	seconds.Store(59)
	now := func() time.Time { return base.Add(time.Duration(seconds.Load()) * time.Second) }
	r, err := openObservation(&cfg, fixedObservationLogger(), now)
	if err != nil {
		t.Fatal(err)
	}
	const size = observationLargeBodyBytes + 1
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", size)))
	request.ContentLength = -1
	request.ProtoMajor = 2
	r.observeHTTP(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if n, err := io.Copy(io.Discard, req.Body); err != nil || n != size {
			t.Error("request measurements lost streaming body bytes")
		}
		// Keep the request open through a complete minute with no new
		// arrivals or completions, while sampling the recorder normally.
		for second := int64(60); second <= 120; second++ {
			r.mu.Lock()
			seconds.Store(second)
			r.advance(now())
			r.mu.Unlock()
		}
		observeProxyResponse(&http.Response{Request: req, StatusCode: http.StatusOK,
			Header: http.Header{"Content-Type": {"text/event-stream"}}, ContentLength: -1})
		io.WriteString(w, "event")
	})).ServeHTTP(httptest.NewRecorder(), request)
	if err := r.close(); err != nil {
		t.Fatal(err)
	}
	started := savedObservation(t, cfg.Observation.ReportDir, base)
	inFlight := savedObservation(t, cfg.Observation.ReportDir, base.Add(time.Minute))
	if inFlight.Partial || inFlight.PeakOpenExchanges != 1 || inFlight.RequestsBySecond != [60]uint64{} ||
		inFlight.Buckets != [3][3]observationBucket{} {
		t.Fatalf("complete in-flight minute should expose one open exchange with no starts, completions or byte totals")
	}
	completed := savedObservation(t, cfg.Observation.ReportDir, base.Add(2*time.Minute))
	bucket := completed.Buckets[1][1]
	if started.RequestsBySecond[59] != 1 || started.Buckets[1][1].Exchanges != 0 ||
		bucket.Exchanges != 1 || bucket.RequestBytes != size || bucket.ResponseBytes != 5 ||
		bucket.Streaming != 1 || bucket.Large != 1 || bucket.IncompleteRequests != 0 ||
		bucket.RequestHistogram[bits.Len(size)] != 1 || completed.PeakOpenExchanges != 1 {
		t.Fatal("streaming completion did not preserve the scheduled arrival and measured body totals across minute rollover")
	}
}

func TestObservationRollsMinuteSlotsWithoutReplacingNewerReport(t *testing.T) {
	dir := t.TempDir()
	at := time.Unix(1_800_000_000, 0)
	scope := observationScope{Installation: "test", Target: "sizing", Route: "fixed-upstream"}
	old := observationMinute{Format: observationFormat, Activation: ActivationObserving, Scope: scope, Minute: at.Unix()}
	current := old
	current.Minute += int64((24 * time.Hour) / time.Second)
	if err := writeObservationMinute(dir, old); err != nil {
		t.Fatal(err)
	}
	if err := writeObservationMinute(dir, current); err != nil {
		t.Fatal(err)
	}
	if err := writeObservationMinute(dir, old); err == nil {
		t.Fatal("earlier wall clock overwrote the new report")
	}
	if got := savedObservation(t, dir, at); got.Minute != current.Minute {
		t.Fatal("rolling slot did not retain the current date")
	}
}

func TestObservationModeRejectsConflictingConfigAndHTTP2FrameLogging(t *testing.T) {
	cfg := observationTestConfig(t.TempDir(), "http://127.0.0.1:1")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	wrong := cfg
	wrong.Activation = ""
	if err := wrong.Validate(); err == nil {
		t.Fatal("ordinary capture accepted observation-only options")
	}
	wrong = cfg
	wrong.CaptureFailurePolicy = contract.CaptureEvidenceRequired
	if err := wrong.Validate(); err == nil {
		t.Fatal("observation accepted an incompatible evidence-required policy")
	}
	wrong = cfg
	wrong.Diagnostics = &Diagnostics{DeliveryTrace: true}
	if err := wrong.Validate(); err == nil {
		t.Fatal("observation accepted per-record delivery diagnostics")
	}
	wrong = cfg
	wrong.TLSChannelBinding = true
	if err := wrong.Validate(); err == nil {
		t.Fatal("observation accepted TLS channel commitment capture")
	}
	t.Setenv("GODEBUG", "http2debug=2")
	if g, err := Open(&cfg, Options{Logger: fixedObservationLogger()}); err == nil {
		g.Close()
		t.Fatal("observation started with process-wide HTTP/2 frame logging")
	}
}

func BenchmarkObservationForwarding(b *testing.B) {
	body := bytes.Repeat([]byte("q"), 4096)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		io.Copy(io.Discard, req.Body)
		w.Write(body)
	}))
	defer upstream.Close()
	for _, protocol := range []string{"h1", "h2"} {
		for _, observe := range []bool{false, true} {
			name := fmt.Sprintf("%s/observe=%t", protocol, observe)
			b.Run(name, func(b *testing.B) {
				cfg := observationTestConfig(b.TempDir(), upstream.URL)
				logger := fixedObservationLogger()
				proxy, _, err := forwardingProxy(&cfg, nil, logger)
				if err != nil {
					b.Fatal(err)
				}
				handler := capture.ObserveForward(proxy)
				if observe {
					recorder, err := openObservation(&cfg, logger, nil)
					if err != nil {
						b.Fatal(err)
					}
					defer recorder.close()
					modify := proxy.ModifyResponse
					proxy.ModifyResponse = func(resp *http.Response) error {
						observeProxyResponse(resp)
						return modify(resp)
					}
					handler = recorder.observeHTTP(handler)
				}
				server := httptest.NewUnstartedServer(handler)
				server.EnableHTTP2 = protocol == "h2"
				server.StartTLS()
				defer server.Close()
				client := server.Client()
				b.ReportAllocs()
				var samples [1024]int64
				i := 0
				for b.Loop() {
					began := time.Now()
					resp, err := client.Post(server.URL, "application/octet-stream", bytes.NewReader(body))
					if err != nil {
						b.Fatal(err)
					}
					n, err := io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					if err != nil || n != int64(len(body)) || resp.StatusCode != 200 || (resp.ProtoMajor == 2) != server.EnableHTTP2 {
						b.Fatal("synthetic two-body TLS exchange did not complete")
					}
					samples[i%len(samples)] = time.Since(began).Nanoseconds()
					i++
				}
				latencies := samples[:min(i, len(samples))]
				sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
				b.ReportMetric(float64(latencies[(len(latencies)*50+99)/100-1]), "p50-client-ns")
				b.ReportMetric(float64(latencies[(len(latencies)*99+99)/100-1]), "p99-client-ns")
			})
		}
	}
}

func TestObservationConfigDigestMatchesTheInstalledEffectiveScope(t *testing.T) {
	cfg := observationTestConfig(t.TempDir(), "http://127.0.0.1:1")
	cfg.Limits = Limits{}
	bound, err := ObservationConfigDigest(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	g, err := Open(&cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	var scope observationScope
	data, err := os.ReadFile(filepath.Join(cfg.Observation.ReportDir, "scope.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &scope); err != nil {
		t.Fatal(err)
	}
	if bound != scope.ConfigSHA256 {
		t.Fatal("plan digest differs from the emitter's effective defaulted scope")
	}
}
