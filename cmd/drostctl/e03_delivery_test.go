package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"
)

// deliveryTrace is one line of a gateway's delivery-trace.jsonl
// (internal/gateway/producer.Trace).
type deliveryTrace struct {
	Sequence       uint64    `json:"sequence"`
	EvidenceID     string    `json:"evidence_id"`
	Kind           string    `json:"kind"`
	Stage          string    `json:"stage"`
	ObservedAt     time.Time `json:"observed_at"`
	CompletedAt    time.Time `json:"completed_at"`
	SealedAt       time.Time `json:"sealed_at"`
	PickedAt       time.Time `json:"picked_at"`
	Blobs          int       `json:"blobs"`
	BlobBytes      int64     `json:"blob_bytes"`
	UploadMS       float64   `json:"upload_ms"`
	CommitMS       float64   `json:"commit_ms"`
	LocalDurableAt time.Time `json:"local_durable_at"`
	DeliveredAt    time.Time `json:"delivered_at"`
	Attempts       int       `json:"attempts"`
	Batch          int       `json:"batch,omitempty"`
	gateway        string
}

func readTraces(t *testing.T, files map[string]string) []deliveryTrace {
	t.Helper()
	var out []deliveryTrace
	for gw, path := range files {
		f, err := os.Open(path)
		if err != nil {
			t.Fatalf("delivery trace %s: %v", gw, err)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var tr deliveryTrace
			if err := json.Unmarshal(sc.Bytes(), &tr); err != nil {
				t.Fatalf("trace line %q: %v", sc.Text(), err)
			}
			tr.gateway = gw
			out = append(out, tr)
		}
		f.Close()
	}
	return out
}

func msBetween(a, b time.Time) int64 { return b.Sub(a).Milliseconds() }

// stageBreakdown summarizes where each record's delivery time went. All
// stamps except local_durable_at come from the gateway's clock; the platform
// and gateways share one host clock in this harness.
func stageBreakdown(traces []deliveryTrace) map[string]any {
	var capture, seal, queue, upload, commit, delivery, durable []int64
	kinds := map[string]int{}
	var bytes int64
	for _, tr := range traces {
		kinds[tr.Kind+"/"+tr.Stage]++
		bytes += tr.BlobBytes
		capture = append(capture, msBetween(tr.ObservedAt, tr.CompletedAt))
		seal = append(seal, msBetween(tr.CompletedAt, tr.SealedAt))
		queue = append(queue, msBetween(tr.SealedAt, tr.PickedAt))
		upload = append(upload, int64(tr.UploadMS))
		commit = append(commit, int64(tr.CommitMS))
		delivery = append(delivery, msBetween(tr.PickedAt, tr.DeliveredAt))
		durable = append(durable, msBetween(tr.ObservedAt, tr.LocalDurableAt))
	}
	return map[string]any{
		"records": len(traces), "records_by_kind_stage": kinds, "blob_bytes": bytes,
		"observed_to_completed_ms": percentiles(capture), "completed_to_sealed_ms": percentiles(seal),
		"sealed_to_picked_queue_ms": percentiles(queue), "blob_upload_ms": percentiles(upload), "record_commit_ms": percentiles(commit),
		"picked_to_delivered_ms": percentiles(delivery), "observed_to_local_durable_ms": percentiles(durable),
	}
}

// burstSummary reports the first usable evidence (any record of the burst
// durable) and when every final record was durable, relative to the last
// client response.
func burstSummary(traces []deliveryTrace, lastResponse time.Time) map[string]any {
	var first, firstFinal, lastFinal time.Time
	finals := 0
	for _, tr := range traces {
		if first.IsZero() || tr.LocalDurableAt.Before(first) {
			first = tr.LocalDurableAt
		}
		if tr.Kind == "http_transaction" && (tr.Stage == "" || tr.Stage == "final") {
			finals++
			if firstFinal.IsZero() || tr.LocalDurableAt.Before(firstFinal) {
				firstFinal = tr.LocalDurableAt
			}
			if tr.LocalDurableAt.After(lastFinal) {
				lastFinal = tr.LocalDurableAt
			}
		}
	}
	var earliestObserved time.Time
	for _, tr := range traces {
		if earliestObserved.IsZero() || tr.ObservedAt.Before(earliestObserved) {
			earliestObserved = tr.ObservedAt
		}
	}
	return map[string]any{"final_records": finals,
		"first_usable_evidence_after_first_observation_ms": msBetween(earliestObserved, first),
		"first_final_durable_after_first_observation_ms":   msBetween(earliestObserved, firstFinal),
		"all_finals_durable_after_last_client_response_ms": msBetween(lastResponse, lastFinal),
		"all_finals_durable_after_first_observation_ms":    msBetween(earliestObserved, lastFinal),
		"last_client_response_after_first_observation_ms":  msBetween(earliestObserved, lastResponse),
	}
}

// fsyncCost measures the host's cost of syncing a freshly written 64 KiB
// file (F_FULLFSYNC on macOS via File.Sync), the primitive behind every
// blob stage and catalog commit.
func fsyncCost(t *testing.T, dir string, n int) map[string]int64 {
	var us []int64
	buf := bytes.Repeat([]byte("f"), 64<<10)
	for i := 0; i < n; i++ {
		f, err := os.Create(filepath.Join(dir, "fsync-probe"))
		if err != nil {
			t.Fatal(err)
		}
		f.Write(buf)
		start := time.Now()
		f.Sync()
		us = append(us, time.Since(start).Microseconds())
		f.Close()
	}
	os.Remove(filepath.Join(dir, "fsync-probe"))
	return percentiles(us)
}

// TestE03DeliveryEnvelope measures producer delivery on a two-gateway
// native foundation of real processes with delivery tracing on: light load,
// a 500-request burst over both gateways and 100 concurrent 64 KiB uploads,
// each repeated SENTRY_E03_DELIVERY_RUNS times (default 3). It reports the
// per-record stage breakdown (capture, seal, queue wait, blob upload, record
// commit) that explains delivery latency. Opt in with
// SENTRY_E03_DELIVERY=<report.json>; SENTRY_E03_DELIVERY_LABEL names the
// build under test.
func TestE03DeliveryEnvelope(t *testing.T) {
	dst := os.Getenv("SENTRY_E03_DELIVERY")
	if dst == "" {
		t.Skip("set SENTRY_E03_DELIVERY=<report.json> to measure producer delivery")
	}
	runs := 3
	if v, err := strconv.Atoi(os.Getenv("SENTRY_E03_DELIVERY_RUNS")); err == nil && v > 0 {
		runs = v
	}
	work := t.TempDir()
	bin := filepath.Join(work, "bin")
	buildBinaries(t, bin)
	dir := filepath.Join(work, "foundation")
	os.Mkdir(dir, 0o700)
	profile := writeEdgeProfile(t, dir, bin, "two-gateway", func(p map[string]any) {
		p["installation"] = "e03-delivery"
		p["edge"].(map[string]any)["diagnostics"] = map[string]any{"delivery_trace": true}
	})
	if out, err := drostctl(t, bin, "apply", "-profile", profile, "-auto-approve"); err != nil {
		t.Fatalf("apply: %v %s", err, out)
	}
	t.Cleanup(func() { drostctl(t, bin, "stop", "-profile", profile) })
	if out, err := drostctl(t, bin, "start", "-profile", profile); err != nil {
		t.Fatalf("start: %v %s", err, out)
	}
	state := filepath.Join(dir, ".state")
	op := &operator{t: t, bin: bin, profile: profile, state: state}
	var prof map[string]any
	data, _ := os.ReadFile(profile)
	json.Unmarshal(data, &prof)
	extra := prof["edge"].(map[string]any)["extra_gateways"].([]any)[0].(map[string]any)
	gws := []string{prof["gateway"].(map[string]any)["listen"].(string), extra["listen"].(string)}
	traceFiles := map[string]string{
		"gw-1": filepath.Join(state, "gateway-state", "delivery-trace.jsonl"),
		"gw-2": filepath.Join(state, "gateway-"+extra["producer"].(string)+"-state", "delivery-trace.jsonl"),
	}
	pool := x509.NewCertPool()
	ca, _ := os.ReadFile(filepath.Join(state, "secrets", "clients", "edge-ca.pem"))
	pool.AppendCertsFromPEM(ca)
	h2 := func() *http2Client {
		return newHTTP2Client(pool)
	}
	clients := []*http2Client{h2(), h2()}
	pids := map[string]int{"platform": op.pid("platform"), "gateway gw-1": op.pid("gateway"), "gateway gw-2": op.pid("gateway-gw-2"), "fixture": op.pid("fixture")}
	sampler := newSampler(pids)
	defer func() { close(sampler.stop); <-sampler.stopped }()

	label := os.Getenv("SENTRY_E03_DELIVERY_LABEL")
	report := map[string]any{"format": "drost.sentry.e03-delivery.v1", "label": label, "runs_per_workload": runs,
		"host":         fmt.Sprintf("%s/%s, %d logical CPUs, all processes on loopback, no other deliberate load", runtime.GOOS, runtime.GOARCH, runtime.NumCPU()),
		"fsync_64k_us": fsyncCost(t, state, 50)}

	// waitTraces waits until every request sent since mark has a final
	// record traced and returns the traces observed at or after mark.
	waitTraces := func(mark time.Time, finals int) []deliveryTrace {
		t.Helper()
		deadline := time.Now().Add(240 * time.Second)
		for {
			var got []deliveryTrace
			n := 0
			for _, tr := range readTraces(t, traceFiles) {
				if tr.ObservedAt.Before(mark) {
					continue
				}
				got = append(got, tr)
				if tr.Kind == "http_transaction" && (tr.Stage == "" || tr.Stage == "final") {
					n++
				}
			}
			if n >= finals {
				return got
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d of %d final records delivered after 240 s", n, finals)
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	settle := func() {
		// Let the previous workload's records drain before the next mark.
		time.Sleep(2 * time.Second)
	}
	var mu sync.Mutex

	var light []map[string]any
	for r := 0; r < runs; r++ {
		settle()
		mark := time.Now()
		var lat []int64
		for i := 0; i < 60; i++ {
			_, d := clients[i%2].send("GET", fmt.Sprintf("https://%s/api/items/%d", gws[i%2], i%10), nil)
			lat = append(lat, d.Milliseconds())
			time.Sleep(200 * time.Millisecond)
		}
		traces := waitTraces(mark, 60)
		light = append(light, map[string]any{"requests": 60, "rate_per_s": 5, "client_latency_ms": percentiles(lat), "stages": stageBreakdown(traces)})
	}
	report["light"] = light

	var bursts []map[string]any
	for r := 0; r < runs; r++ {
		settle()
		mark := time.Now()
		var lat []int64
		var last time.Time
		var wg sync.WaitGroup
		next := make(chan int)
		for w := 0; w < 25; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range next {
					code, d := clients[i%2].send("GET", fmt.Sprintf("https://%s/api/items/%d", gws[i%2], i%10), nil)
					mu.Lock()
					if code == 200 {
						lat = append(lat, d.Milliseconds())
					}
					if now := time.Now(); now.After(last) {
						last = now
					}
					mu.Unlock()
				}
			}()
		}
		for i := 0; i < 500; i++ {
			next <- i
		}
		close(next)
		wg.Wait()
		traces := waitTraces(mark, 500)
		bursts = append(bursts, map[string]any{"requests": 500, "concurrency": 25, "gateways": 2, "succeeded": len(lat), "client_latency_ms": percentiles(lat),
			"stages": stageBreakdown(traces), "burst": burstSummary(traces, last)})
	}
	report["burst_500"] = bursts

	body := bytes.Repeat([]byte("s"), 64<<10)
	var uploads []map[string]any
	for r := 0; r < runs; r++ {
		settle()
		mark := time.Now()
		var lat []int64
		var last time.Time
		var wg sync.WaitGroup
		for i := 0; i < 100; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				code, d := clients[0].send("POST", "https://"+gws[0]+"/upload", body)
				mu.Lock()
				if code == 200 {
					lat = append(lat, d.Milliseconds())
				}
				if now := time.Now(); now.After(last) {
					last = now
				}
				mu.Unlock()
			}()
		}
		wg.Wait()
		traces := waitTraces(mark, 100)
		uploads = append(uploads, map[string]any{"concurrent_uploads": 100, "body_bytes_each": len(body), "connections": 1, "succeeded": len(lat), "client_latency_ms": percentiles(lat),
			"stages": stageBreakdown(traces), "burst": burstSummary(traces, last)})
	}
	report["uploads_64k"] = uploads

	sampler.sample()
	sampler.mu.Lock()
	peak := map[string]float64{}
	for k, v := range sampler.maxRSS {
		peak[k] = round2(float64(v) / 1024)
	}
	sampler.mu.Unlock()
	report["peak_rss_mib"] = peak
	out, _ := json.MarshalIndent(report, "", "  ")
	os.WriteFile(dst, append(out, '\n'), 0o600)
	t.Logf("%s", out)
}

// http2Client sends requests over one HTTP/2 connection.
type http2Client struct{ c *http.Client }

func newHTTP2Client(pool *x509.CertPool) *http2Client {
	return &http2Client{c: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, MaxConnsPerHost: 1,
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: []string{"h2"}}}}}
}

func (h *http2Client) send(method, url string, body []byte) (int, time.Duration) {
	start := time.Now()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, _ := http.NewRequest(method, url, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := h.c.Do(req)
	if err != nil {
		return 0, time.Since(start)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, time.Since(start)
}
