package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// processSampler polls ps for the RSS and CPU time of the foundation's
// processes.
type processSampler struct {
	mu      sync.Mutex
	pids    map[string]int
	maxRSS  map[string]int64 // KiB
	cpu     map[string]float64
	stop    chan struct{}
	stopped chan struct{}
}

func psSample(pid int) (rssKiB int64, cpuSec float64, ok bool) {
	if runtime.GOOS == "linux" {
		return procSample(pid)
	}
	out, err := exec.Command("ps", "-o", "rss=,time=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, 0, false
	}
	f := strings.Fields(string(out))
	if len(f) != 2 {
		return 0, 0, false
	}
	rssKiB, _ = strconv.ParseInt(f[0], 10, 64)
	// [[dd-]hh:]mm:ss.ss
	parts := strings.Split(f[1], ":")
	for _, p := range parts {
		v, _ := strconv.ParseFloat(strings.ReplaceAll(p, "-", ""), 64)
		cpuSec = cpuSec*60 + v
	}
	return rssKiB, cpuSec, true
}

// procSample reads /proc on Linux: ps may be absent (container images) and
// its time column has one-second resolution.
func procSample(pid int) (rssKiB int64, cpuSec float64, ok bool) {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, false
	}
	// Fields after the parenthesized command name: utime is field 14 and
	// stime field 15 of the whole line, in clock ticks (USER_HZ, 100).
	rest := string(stat[strings.LastIndexByte(string(stat), ')')+2:])
	f := strings.Fields(rest)
	if len(f) < 13 {
		return 0, 0, false
	}
	utime, _ := strconv.ParseFloat(f[11], 64)
	stime, _ := strconv.ParseFloat(f[12], 64)
	status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for _, l := range strings.Split(string(status), "\n") {
		if v, found := strings.CutPrefix(l, "VmRSS:"); found {
			rssKiB, _ = strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
		}
	}
	return rssKiB, (utime + stime) / 100, true
}

func newSampler(pids map[string]int) *processSampler {
	s := &processSampler{pids: pids, maxRSS: map[string]int64{}, cpu: map[string]float64{}, stop: make(chan struct{}), stopped: make(chan struct{})}
	go func() {
		defer close(s.stopped)
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			s.sample()
			select {
			case <-s.stop:
				return
			case <-t.C:
			}
		}
	}()
	return s
}

func (s *processSampler) sample() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, pid := range s.pids {
		if rss, cpu, ok := psSample(pid); ok {
			if rss > s.maxRSS[name] {
				s.maxRSS[name] = rss
			}
			s.cpu[name] = cpu
		}
	}
}

// window returns the CPU seconds each process used since a previous
// snapshot and the peak RSS since the sampler started.
func (s *processSampler) snapshot() map[string]float64 {
	s.sample()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]float64{}
	for k, v := range s.cpu {
		out[k] = v
	}
	return out
}

func percentiles(ms []int64) map[string]int64 {
	if len(ms) == 0 {
		return nil
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i] < ms[j] })
	at := func(q float64) int64 { return ms[min(len(ms)-1, int(q*float64(len(ms))))] }
	out := map[string]int64{"n": int64(len(ms)), "min": ms[0], "p50": at(0.5), "max": ms[len(ms)-1]}
	if len(ms) >= 20 {
		out["p95"] = at(0.95)
	}
	if len(ms) >= 100 {
		out["p99"] = at(0.99)
	}
	return out
}

// TestE02Envelope measures the local resource and latency envelope of a
// two-gateway direct-tls foundation of real processes. Opt in with
// SENTRY_E02_ENVELOPE=<report.json>.
func TestE02Envelope(t *testing.T) {
	dst := os.Getenv("SENTRY_E02_ENVELOPE")
	if dst == "" {
		t.Skip("set SENTRY_E02_ENVELOPE=<report.json> to measure the resource envelope")
	}
	work := t.TempDir()
	bin := filepath.Join(work, "bin")
	buildBinaries(t, bin)
	dir := filepath.Join(work, "foundation")
	os.Mkdir(dir, 0o700)
	profile := writeEdgeProfile(t, dir, bin, "two-gateway", func(p map[string]any) { p["installation"] = "e02-envelope" })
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
	gws := []string{prof["gateway"].(map[string]any)["listen"].(string), prof["edge"].(map[string]any)["extra_gateways"].([]any)[0].(map[string]any)["listen"].(string)}
	pool := x509.NewCertPool()
	ca, _ := os.ReadFile(filepath.Join(state, "secrets", "clients", "edge-ca.pem"))
	pool.AppendCertsFromPEM(ca)
	h2 := func() *http.Client {
		return &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, MaxConnsPerHost: 1,
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: []string{"h2"}}}}
	}
	clients := []*http.Client{h2(), h2()}
	readerTok, _ := os.ReadFile(filepath.Join(state, "secrets", "clients", "reader.token"))
	reader := strings.TrimSpace(string(readerTok))
	pids := map[string]int{"platform": op.pid("platform"), "gateway gw-1": op.pid("gateway"), "gateway gw-2": op.pid("gateway-gw-2"), "fixture": op.pid("fixture")}
	sampler := newSampler(pids)
	defer func() { close(sampler.stop); <-sampler.stopped }()
	report := map[string]any{"format": "drost.sentry.e02-envelope.v1", "host": "development Mac (darwin/arm64), all processes on loopback", "gateways": 2}

	// durability waits until n observations since t0 are local_durable and
	// returns their observed -> local_durable delays.
	durability := func(since time.Time, n int) []int64 {
		t.Helper()
		deadline := time.Now().Add(180 * time.Second)
		for {
			type obsPage struct {
				Observations []struct {
					Kind       string `json:"kind"`
					Stage      string `json:"stage"`
					ObservedAt string `json:"observed_at"`
					Durability struct {
						LocalDurableAt string `json:"local_durable_at"`
					} `json:"durability"`
				} `json:"observations"`
				Next string `json:"next"`
			}
			var delays []int64
			after := ""
			for {
				var page obsPage // fresh: an absent next must not repeat the last cursor
				if code := op.call(reader, "POST", "/v1/observations/query", map[string]any{"target": "demo-web", "since": since.UTC().Format(time.RFC3339Nano), "limit": 200, "after": after}, &page); code != 200 {
					t.Fatalf("observation query: %d", code)
				}
				for _, o := range page.Observations {
					if o.Kind != "http_transaction" || o.Stage == "open" || o.Durability.LocalDurableAt == "" {
						continue
					}
					a, _ := time.Parse(time.RFC3339Nano, o.ObservedAt)
					b, _ := time.Parse(time.RFC3339Nano, o.Durability.LocalDurableAt)
					delays = append(delays, b.Sub(a).Milliseconds())
				}
				if page.Next == "" || len(page.Observations) == 0 {
					break
				}
				after = page.Next
			}
			if len(delays) >= n {
				return delays
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d of %d observations local_durable after 180 s", len(delays), n)
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	send := func(c *http.Client, method, url string, body []byte) (int, time.Duration) {
		start := time.Now()
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, _ := http.NewRequest(method, url, rd)
		if body != nil {
			req.Header.Set("Content-Type", "application/octet-stream")
		}
		resp, err := c.Do(req)
		if err != nil {
			return 0, time.Since(start)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, time.Since(start)
	}

	// Idle.
	cpu0 := sampler.snapshot()
	time.Sleep(5 * time.Second)
	cpu1 := sampler.snapshot()
	idle := map[string]float64{}
	for k := range cpu1 {
		idle[k] = round2((cpu1[k] - cpu0[k]) / 5 * 100)
	}
	report["idle_cpu_percent"] = idle

	// Low load: 60 requests at 5 per second, alternating gateways.
	since := time.Now().Add(-time.Second)
	var low []int64
	for i := 0; i < 60; i++ {
		_, d := send(clients[i%2], "GET", fmt.Sprintf("https://%s/api/items/%d", gws[i%2], i%10), nil)
		low = append(low, d.Milliseconds())
		time.Sleep(200 * time.Millisecond)
	}
	report["low_load"] = map[string]any{"requests": 60, "rate_per_s": 5, "client_latency_ms": percentiles(low), "observed_to_local_durable_ms": percentiles(durability(since, 60))}

	// Burst: 500 requests from 25 concurrent workers over HTTP/2.
	cpu2 := sampler.snapshot()
	since = time.Now().Add(-time.Second)
	burstStart := time.Now()
	var mu sync.Mutex
	var burst []int64
	var wg sync.WaitGroup
	next := make(chan int)
	for w := 0; w < 25; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				code, d := send(clients[i%2], "GET", fmt.Sprintf("https://%s/api/items/%d", gws[i%2], i%10), nil)
				mu.Lock()
				if code == 200 {
					burst = append(burst, d.Milliseconds())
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
	sent := time.Since(burstStart)
	delays := durability(since, 500)
	drained := time.Since(burstStart)
	cpu3 := sampler.snapshot()
	burstCPU := map[string]float64{}
	for k := range cpu3 {
		burstCPU[k] = round2(cpu3[k] - cpu2[k])
	}
	report["burst"] = map[string]any{"requests": 500, "concurrency": 25, "protocol": "HTTP/2", "send_s": round2(sent.Seconds()), "send_rate_per_s": round2(500 / sent.Seconds()),
		"all_local_durable_after_s": round2(drained.Seconds()), "drain_rate_per_s": round2(500 / drained.Seconds()), "succeeded": len(burst),
		"client_latency_ms": percentiles(burst), "observed_to_local_durable_ms": percentiles(delays), "cpu_seconds": burstCPU}

	// Concurrent streams with bodies on one HTTP/2 connection.
	body := bytes.Repeat([]byte("s"), 64<<10)
	since = time.Now().Add(-time.Second)
	streamStart := time.Now()
	var okStreams int
	var streamLat []int64
	wg = sync.WaitGroup{}
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, d := send(clients[0], "POST", "https://"+gws[0]+"/upload", body)
			mu.Lock()
			if code == 200 {
				okStreams++
				streamLat = append(streamLat, d.Milliseconds())
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	report["streams"] = map[string]any{"concurrent_streams": 100, "connections": 1, "body_bytes_each": len(body), "succeeded": okStreams, "wall_s": round2(time.Since(streamStart).Seconds()),
		"client_latency_ms": percentiles(streamLat), "observed_to_local_durable_ms": percentiles(durability(since, 100))}

	// Inspection: the same uploads with a body policy installed (pre-forward
	// inspection of every request) and without.
	defTok, _ := os.ReadFile(filepath.Join(state, "secrets", "clients", "defender.token"))
	defender := strings.TrimSpace(string(defTok))
	var grant map[string]any
	g, _ := os.ReadFile(filepath.Join(state, "secrets", "clients", "defender.grant.json"))
	json.Unmarshal(g, &grant)
	var obsPage struct {
		Observations []struct {
			EvidenceID string `json:"evidence_id"`
		} `json:"observations"`
	}
	op.call(reader, "POST", "/v1/observations/query", map[string]any{"target": "demo-web", "limit": 1}, &obsPage)
	deny := map[string]any{"methods": []string{"POST"}, "route": map[string]any{"route_id": "upload"},
		"body": map[string]any{"representation": "payload_bytes.v1", "max_inspect_bytes": 16384, "literals": []any{map[string]any{"text": "never-sent-sentinel"}}}}
	var preview map[string]any
	if code := op.call(defender, "POST", "/v1/actions/preview", map[string]any{"type": "gateway.request_deny", "target": "demo-web", "deny": deny}, &preview); code != 200 {
		t.Fatalf("preview %d %v", code, preview)
	}
	var act map[string]any
	if code := op.call(defender, "POST", "/v1/actions", map[string]any{"format": "drost.sentry.action-request.v2", "type": "gateway.request_deny", "target": "demo-web", "mode": "enforce",
		"duration_seconds": 900, "grant_id": grant["grant_id"], "grant_revision": grant["revision"], "preview_id": preview["preview_id"],
		"citations": map[string]any{"evidence_ids": []string{obsPage.Observations[0].EvidenceID}}, "reason": "envelope: inspect every upload",
		"idempotency_key": fmt.Sprintf("envelope-%d", time.Now().UnixNano()), "agent_name": "envelope", "agent_version": "1", "deny": deny}, &act); code != 201 {
		t.Fatalf("action %d %v", code, act)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		var a map[string]any
		op.call(defender, "GET", "/v1/actions/"+act["action_id"].(string), nil, &a)
		if a["state"] == "verified" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("body control not verified: %v", a["state"])
		}
		time.Sleep(200 * time.Millisecond)
	}
	uploads := func() []int64 {
		var lat []int64
		small := bytes.Repeat([]byte("b"), 8<<10)
		for i := 0; i < 200; i++ {
			code, d := send(clients[i%2], "POST", "https://"+gws[i%2]+"/upload", small)
			if code == 200 {
				lat = append(lat, d.Microseconds())
			}
		}
		return lat
	}
	inspected := uploads()
	op.call(defender, "POST", "/v1/actions/"+act["action_id"].(string)+"/revoke", map[string]any{"reason": "envelope done"}, nil)
	time.Sleep(2 * time.Second)
	plain := uploads()
	report["inspection"] = map[string]any{"uploads_each": 200, "body_bytes": 8 << 10, "max_inspect_bytes": 16384, "policy": "one literal, pre_forward",
		"client_latency_us_with_body_policy": percentiles(inspected), "client_latency_us_without_body_policy": percentiles(plain),
		"note": "the difference is the gateway's read-ahead of the whole body before forwarding plus matching; matcher cost alone: internal/bodymatch BenchmarkLiterals"}

	var gaps struct {
		Events []any `json:"events"`
	}
	op.call(reader, "GET", "/v1/events?types=capture.gap&target=demo-web&limit=500", nil, &gaps)
	report["capture_gaps"] = len(gaps.Events)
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

func round2(v float64) float64 { return float64(int64(v*100+0.5)) / 100 }
