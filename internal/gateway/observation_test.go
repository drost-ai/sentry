package gateway

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"math/bits"
	"net/http"
	"net/http/httptest"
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
	// Two minute boundaries. The middle minute contains explicit zero
	// arrivals, distinguishing a quiet minute from an absent report.
	second.Store(60)
	observer.mu.Lock()
	observer.advance(now())
	observer.mu.Unlock()
	second.Store(120)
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
	if quiet.Partial || quiet.RequestsBySecond != [60]uint64{} || quiet.Buckets != [3][3]observationBucket{} {
		t.Fatal("quiet complete minute was unavailable or incorrectly counted")
	}
	t.Log("G10 512 distinct methods, hosts, paths and queries stayed within one fixed bucket; exact bytes, histogram and quiet minute passed")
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
		seconds.Store(60)
		observeProxyResponse(&http.Response{Request: req, StatusCode: http.StatusOK,
			Header: http.Header{"Content-Type": {"text/event-stream"}}, ContentLength: -1})
		io.WriteString(w, "event")
	})).ServeHTTP(httptest.NewRecorder(), request)
	if err := r.close(); err != nil {
		t.Fatal(err)
	}
	started := savedObservation(t, cfg.Observation.ReportDir, base)
	completed := savedObservation(t, cfg.Observation.ReportDir, base.Add(time.Minute))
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
