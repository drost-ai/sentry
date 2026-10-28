package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The E03 SC-14 envelope harness drives a native installation of real
// processes (platform, one or two gateways, fixture upstream) with a
// local archive and the delivery and archive traces on. Every stamp it
// compares comes from the one host clock all processes share; the report
// records the gateways' measured skew from platform health.

// envelope is one running installation under measurement.
type envelope struct {
	t        *testing.T
	op       *operator
	topo     string
	dir      string
	state    string
	target   string
	gws      []string
	traces   map[string]string
	h2       []*http2Client
	l4mu     sync.Mutex
	l4       map[string]*http.Client
	sampler  *processSampler
	tokens   map[string]string
	apiFast  *http.Client
	platform string
	errors   []map[string]any // first error responses through a gateway
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return def
}

func envDuration(k string, def time.Duration) time.Duration {
	if v := os.Getenv(k); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

// startEnvelope applies and starts an edge profile (two-gateway or
// proxy-v2) with a local archive and tracing; mutate adjusts the profile.
func startEnvelope(t *testing.T, topo, installation string, mutate func(map[string]any)) *envelope {
	t.Helper()
	work := t.TempDir()
	bin := filepath.Join(work, "bin")
	buildBinaries(t, bin)
	dir := filepath.Join(work, "installation")
	os.Mkdir(dir, 0o700)
	profile := writeEdgeProfile(t, dir, bin, topo, func(p map[string]any) {
		p["installation"] = installation
		p["edge"].(map[string]any)["diagnostics"] = map[string]any{"delivery_trace": true}
		arch := map[string]any{"adapter": "local", "keys": map[string]any{"provider": "local"}, "trace": true}
		if age := envInt("SENTRY_E03_SEGMENT_AGE_S", 0); age > 0 {
			arch["segment_max_age_s"] = age
		}
		p["archive"] = arch
		if mutate != nil {
			mutate(p)
		}
	})
	if out, err := drostctl(t, bin, "apply", "-profile", profile, "-auto-approve"); err != nil {
		t.Fatalf("apply: %v %s", err, out)
	}
	t.Cleanup(func() { drostctl(t, bin, "stop", "-profile", profile) })
	if out, err := drostctl(t, bin, "start", "-profile", profile); err != nil {
		t.Fatalf("start: %v %s", err, out)
	}
	state := filepath.Join(dir, ".state")
	e := &envelope{t: t, topo: topo, dir: dir, state: state, op: &operator{t: t, bin: bin, profile: profile, state: state}, l4: map[string]*http.Client{}, tokens: map[string]string{},
		apiFast: &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 4}}}
	var prof map[string]any
	data, _ := os.ReadFile(profile)
	json.Unmarshal(data, &prof)
	e.platform = prof["platform"].(map[string]any)["listen"].(string)
	e.target = prof["target"].(map[string]any)["id"].(string)
	e.gws = []string{prof["gateway"].(map[string]any)["listen"].(string)}
	e.traces = map[string]string{prof["gateway"].(map[string]any)["producer"].(string): filepath.Join(state, "gateway-state", "delivery-trace.jsonl")}
	if extra, ok := prof["edge"].(map[string]any)["extra_gateways"].([]any); ok {
		for _, g := range extra {
			g := g.(map[string]any)
			e.gws = append(e.gws, g["listen"].(string))
			e.traces[g["producer"].(string)] = filepath.Join(state, "gateway-"+g["producer"].(string)+"-state", "delivery-trace.jsonl")
		}
	}
	for _, name := range []string{"admin", "reader", "defender", "defender-b"} {
		tok, _ := os.ReadFile(filepath.Join(state, "secrets", "clients", name+".token"))
		e.tokens[name] = strings.TrimSpace(string(tok))
	}
	if topo != "proxy-v2" {
		pool := x509.NewCertPool()
		ca, _ := os.ReadFile(filepath.Join(state, "secrets", "clients", "edge-ca.pem"))
		pool.AppendCertsFromPEM(ca)
		for range e.gws {
			e.h2 = append(e.h2, newHTTP2Client(pool))
		}
	}
	pids := map[string]int{}
	runDir, _ := os.ReadDir(filepath.Join(state, "run"))
	for _, f := range runDir {
		if name, ok := strings.CutSuffix(f.Name(), ".pid"); ok {
			pids[name] = e.op.pid(name)
		}
	}
	e.sampler = newSampler(pids)
	t.Cleanup(func() { close(e.sampler.stop); <-e.sampler.stopped })
	if keep := os.Getenv("SENTRY_E03_KEEP_LOGS"); keep != "" {
		// Runs before the installation is stopped and its state removed.
		t.Cleanup(func() {
			os.MkdirAll(keep, 0o700)
			logs, _ := os.ReadDir(filepath.Join(state, "logs"))
			for _, f := range logs {
				if data, err := os.ReadFile(filepath.Join(state, "logs", f.Name())); err == nil {
					os.WriteFile(filepath.Join(keep, f.Name()), data, 0o600)
				}
			}
		})
	}
	return e
}

// proxyV2Header is a PROXY protocol v2 header (TCP over IPv4) naming src
// as the client: the harness acts as the trusted L4 sender of the
// proxy-v2 profile, so each qualifying request can come from its own
// source.
func proxyV2Header(src, dst netip.AddrPort) []byte {
	b := []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21, 0x11, 0, 12}
	s, d := src.Addr().As4(), dst.Addr().Unmap().As4()
	b = append(append(b, s[:]...), d[:]...)
	b = binary.BigEndian.AppendUint16(b, src.Port())
	return binary.BigEndian.AppendUint16(b, dst.Port())
}

// l4client returns a keep-alive client whose connections assert src, or,
// for a "fresh:" source, a client for one request on one new connection.
func (e *envelope) l4client(src string) *http.Client {
	fresh := strings.HasPrefix(src, "fresh:")
	addr := netip.MustParseAddr(strings.TrimPrefix(src, "fresh:"))
	if !fresh {
		e.l4mu.Lock()
		defer e.l4mu.Unlock()
		if c := e.l4[src]; c != nil {
			return c
		}
	}
	var port atomic.Uint32
	port.Store(40000)
	dial := func(ctx context.Context, network, a string) (net.Conn, error) {
		c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, a)
		if err != nil {
			return nil, err
		}
		dst, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		if _, err := c.Write(proxyV2Header(netip.AddrPortFrom(addr, uint16(port.Add(1))), dst)); err != nil {
			c.Close()
			return nil, err
		}
		return c, nil
	}
	c := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil, DialContext: dial, DisableKeepAlives: fresh, MaxConnsPerHost: 64, MaxIdleConnsPerHost: 64}}
	if !fresh {
		e.l4[src] = c
	}
	return c
}

// send issues one request through gateway gw (modulo the gateways). src
// is the asserted client address on proxy-v2 and ignored on direct TLS.
func (e *envelope) send(gw int, method, path string, body []byte, src string) (int, time.Duration) {
	if e.topo != "proxy-v2" {
		return e.h2[gw%len(e.h2)].send(method, "https://"+e.gws[gw%len(e.gws)]+path, body)
	}
	start := time.Now()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, _ := http.NewRequest(method, "http://"+e.gws[0]+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := e.l4client(src).Do(req)
	if err != nil {
		return 0, time.Since(start)
	}
	if resp.StatusCode >= 400 {
		e.noteError(resp)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, time.Since(start)
}

// noteError keeps the first few error responses (status, Sentry headers,
// body prefix) for the report.
func (e *envelope) noteError(resp *http.Response) {
	e.l4mu.Lock()
	defer e.l4mu.Unlock()
	if len(e.errors) >= 5 {
		return
	}
	prefix, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	hdr := map[string]string{}
	for k, v := range resp.Header {
		if strings.HasPrefix(k, "Sentry-") || k == "Content-Type" {
			hdr[k] = strings.Join(v, ",")
		}
	}
	e.errors = append(e.errors, map[string]any{"at": time.Now().In(pacific()).Format("15:04:05.000"), "status": resp.StatusCode, "headers": hdr, "body": string(prefix)})
}

// api is a short-timeout API call (a stalled platform is a measurement,
// not a test failure); it returns 0 on a transport error.
func (e *envelope) api(token, method, path string, body, out any) int {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://"+e.platform+path, rd)
	req.Header.Set("Authorization", "Bearer "+e.tokens[token])
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := e.apiFast.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if out != nil {
		json.Unmarshal(data, out)
	}
	return resp.StatusCode
}

// tracesSince reads every gateway's delivery trace for records observed
// at or after mark.
func (e *envelope) tracesSince(mark time.Time) []deliveryTrace {
	var out []deliveryTrace
	for gw, path := range e.traces {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var tr deliveryTrace
			if json.Unmarshal(sc.Bytes(), &tr) == nil && !tr.ObservedAt.Before(mark) {
				tr.gateway = gw
				out = append(out, tr)
			}
		}
		f.Close()
	}
	return out
}

func isFinal(tr deliveryTrace) bool {
	return tr.Kind == "http_transaction" && (tr.Stage == "" || tr.Stage == "final")
}

// waitFinals waits until finals final records observed since mark are
// traced (at most limit) and returns the traces.
func (e *envelope) waitFinals(mark time.Time, finals int, limit time.Duration) []deliveryTrace {
	deadline := time.Now().Add(limit)
	for {
		got := e.tracesSince(mark)
		n := 0
		for _, tr := range got {
			if isFinal(tr) {
				n++
			}
		}
		if n >= finals || time.Now().After(deadline) {
			if n < finals {
				e.t.Logf("%d of %d final records delivered after %s", n, finals, limit)
			}
			return got
		}
		time.Sleep(time.Second)
	}
}

var (
	reArchivePending = regexp.MustCompile(`(\d+) records pending \(oldest ([0-9a-zµ.]+)\)`)
	reDetectorLag    = regexp.MustCompile(`^(\d+) journal events`)
	reWork           = regexp.MustCompile(`(\d+) items, (\d+) due, oldest due ([0-9a-zµ.]+)`)
	reSkew           = regexp.MustCompile(`gateway clock skew (-?\d+) ms`)
)

// healthSample is what platform health reports about queues and backlog.
type healthSample struct {
	At            time.Time      `json:"at"`
	OK            bool           `json:"ok"`
	ArchiveStatus string         `json:"archive_status,omitempty"`
	Pending       int            `json:"archive_pending"`
	OldestPending float64        `json:"archive_oldest_pending_s"`
	DetectorLag   int            `json:"detector_lag"`
	Work          map[string]int `json:"work_depth,omitempty"`
	MaxSkewMS     int            `json:"max_gateway_skew_ms"`
}

func (e *envelope) health() healthSample {
	var h struct {
		Components []struct {
			Component string `json:"component"`
			Status    string `json:"status"`
			Detail    string `json:"detail"`
		} `json:"components"`
	}
	s := healthSample{At: time.Now(), Work: map[string]int{}}
	if e.api("reader", "GET", "/v1/health", nil, &h) != 200 {
		return s
	}
	s.OK = true
	for _, c := range h.Components {
		switch {
		case c.Component == "archive":
			s.ArchiveStatus = c.Status
			if m := reArchivePending.FindStringSubmatch(c.Detail); m != nil {
				s.Pending, _ = strconv.Atoi(m[1])
				d, _ := time.ParseDuration(m[2])
				s.OldestPending = d.Seconds()
			}
		case c.Component == "detector":
			if m := reDetectorLag.FindStringSubmatch(c.Detail); m != nil {
				s.DetectorLag, _ = strconv.Atoi(m[1])
			}
		case strings.HasPrefix(c.Component, "work:"):
			if m := reWork.FindStringSubmatch(c.Detail); m != nil {
				s.Work[strings.TrimPrefix(c.Component, "work:")], _ = strconv.Atoi(m[1])
			}
		case strings.HasPrefix(c.Component, "executor:"):
			if m := reSkew.FindStringSubmatch(c.Detail); m != nil {
				v, _ := strconv.Atoi(m[1])
				s.MaxSkewMS = max(s.MaxSkewMS, abs(v))
			}
		}
	}
	return s
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func dirBytes(dir string) int64 {
	var n int64
	filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

// monitor samples health every second, process CPU/RSS with each sample
// and the state directory's size every 30 s until stopped.
type monitor struct {
	e       *envelope
	stop    chan struct{}
	done    chan struct{}
	mu      sync.Mutex
	samples []healthSample
	disk    [][2]int64 // unix seconds, bytes
	cpu0    map[string]float64
	t0      time.Time
}

func (e *envelope) monitor() *monitor {
	m := &monitor{e: e, stop: make(chan struct{}), done: make(chan struct{}), cpu0: e.sampler.snapshot(), t0: time.Now()}
	go func() {
		defer close(m.done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for i := 0; ; i++ {
			s := e.health()
			m.mu.Lock()
			m.samples = append(m.samples, s)
			m.mu.Unlock()
			if i%30 == 0 {
				b := dirBytes(e.state)
				m.mu.Lock()
				m.disk = append(m.disk, [2]int64{time.Now().Unix(), b})
				m.mu.Unlock()
			}
			select {
			case <-m.stop:
				return
			case <-tick.C:
			}
		}
	}()
	return m
}

// finish stops sampling and summarizes queues and resources.
func (m *monitor) finish() map[string]any {
	close(m.stop)
	<-m.done
	m.disk = append(m.disk, [2]int64{time.Now().Unix(), dirBytes(m.e.state)})
	wall := time.Since(m.t0).Seconds()
	cpu1 := m.e.sampler.snapshot()
	cores, total := map[string]float64{}, 0.0
	for k, v := range cpu1 {
		c := (v - m.cpu0[k]) / wall
		cores[k] = round2(c)
		total += c
	}
	m.e.sampler.mu.Lock()
	rss := map[string]float64{}
	for k, v := range m.e.sampler.maxRSS {
		rss[k] = round2(float64(v) / 1024)
	}
	m.e.sampler.mu.Unlock()
	var pendingMax, lagMax, skewMax, failed int
	var oldestMax float64
	statuses := map[string]int{}
	var series []healthSample
	for i, s := range m.samples {
		if !s.OK {
			failed++
			continue
		}
		pendingMax, lagMax, skewMax = max(pendingMax, s.Pending), max(lagMax, s.DetectorLag), max(skewMax, s.MaxSkewMS)
		oldestMax = max(oldestMax, s.OldestPending)
		statuses[s.ArchiveStatus]++
		if i%10 == 0 {
			series = append(series, s)
		}
	}
	first, last := m.disk[0], m.disk[len(m.disk)-1]
	growth := 0.0
	if last[0] > first[0] {
		growth = float64(last[1]-first[1]) / float64(last[0]-first[0])
	}
	return map[string]any{
		"wall_s": round2(wall), "cpu_cores_avg": cores, "cpu_cores_total_avg": round2(total), "peak_rss_mib": rss,
		"state_dir_bytes_start": first[1], "state_dir_bytes_end": last[1], "state_dir_growth_bytes_per_day": int64(growth * 86400),
		"health_samples": len(m.samples), "health_unanswered": failed, "archive_pending_max": pendingMax, "archive_oldest_pending_max_s": round2(oldestMax),
		"archive_status_samples": statuses, "detector_lag_max": lagMax, "gateway_clock_skew_max_ms": skewMax, "series_every_10s": series,
	}
}

// archiveTrace is one line of the platform's archive-trace.jsonl.
type archiveTrace struct {
	SegmentID      string    `json:"segment_id"`
	Records        int       `json:"records"`
	PlaintextBytes int64     `json:"plaintext_bytes"`
	ObjectBytes    int64     `json:"object_bytes"`
	ManifestBytes  int64     `json:"manifest_bytes"`
	Parts          int       `json:"parts"`
	FirstQueuedAt  time.Time `json:"first_queued_at"`
	LastQueuedAt   time.Time `json:"last_queued_at"`
	CreatedAt      time.Time `json:"created_at"`
	SealedAt       time.Time `json:"sealed_at"`
	UploadedAt     time.Time `json:"uploaded_at"`
	CommittedAt    time.Time `json:"committed_at"`
	ObjectOps      struct {
		Puts         int64 `json:"puts"`
		PartUploads  int64 `json:"part_uploads"`
		Completes    int64 `json:"completes"`
		Heads        int64 `json:"heads"`
		Gets         int64 `json:"gets"`
		Lists        int64 `json:"lists"`
		Deletes      int64 `json:"deletes"`
		BytesWritten int64 `json:"bytes_written"`
		BytesRead    int64 `json:"bytes_read"`
	} `json:"object_ops"`
	KeyOps map[string]int64 `json:"key_ops"`
}

func (e *envelope) archiveTraces() []archiveTrace {
	var out []archiveTrace
	data, _ := os.ReadFile(filepath.Join(e.state, "platform-state", "archive-trace.jsonl"))
	for _, line := range bytes.Split(data, []byte("\n")) {
		var a archiveTrace
		if json.Unmarshal(line, &a) == nil && a.SegmentID != "" {
			out = append(out, a)
		}
	}
	return out
}

// waitArchived waits until health reports no pending records (at most
// limit) and returns how long that took.
func (e *envelope) waitArchived(limit time.Duration) (time.Duration, bool) {
	start := time.Now()
	for time.Since(start) < limit {
		if s := e.health(); s.OK && s.Pending == 0 {
			return time.Since(start), true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return time.Since(start), false
}

// archiveSummary reports the segments committed for a workload of
// requests: per-segment delays, sizes and the object-store and key
// requests (cumulative counters, before versus after) per 1,000 requests.
func archiveSummary(all []archiveTrace, mark time.Time, requests int, seconds float64) map[string]any {
	var before, after *archiveTrace
	var segs []archiveTrace
	for i := range all {
		a := &all[i]
		if a.CommittedAt.Before(mark) {
			before = a
			continue
		}
		if a.LastQueuedAt.Before(mark) {
			before = a // a segment of earlier records, committed after mark
			continue
		}
		segs = append(segs, *a)
		after = a
	}
	if after == nil {
		return map[string]any{"segments": 0}
	}
	var open, upload, commit, firstWait, records []int64
	var plain, object, manifests int64
	parts := 0
	for _, s := range segs {
		open = append(open, s.SealedAt.Sub(s.CreatedAt).Milliseconds())
		upload = append(upload, s.UploadedAt.Sub(s.SealedAt).Milliseconds())
		commit = append(commit, s.CommittedAt.Sub(s.UploadedAt).Milliseconds())
		firstWait = append(firstWait, s.CommittedAt.Sub(s.FirstQueuedAt).Milliseconds())
		records = append(records, int64(s.Records))
		plain += s.PlaintextBytes
		object += s.ObjectBytes
		manifests += s.ManifestBytes
		parts += s.Parts
	}
	var b archiveTrace
	if before != nil {
		b = *before
	}
	per := func(v int64) float64 { return round2(float64(v) * 1000 / float64(max(requests, 1))) }
	o, ob := after.ObjectOps, b.ObjectOps
	return map[string]any{
		"segments": len(segs), "records_per_segment": percentiles(records), "multipart_parts": parts,
		"segment_build_to_seal_ms": percentiles(open), "seal_to_uploaded_ms": percentiles(upload), "uploaded_to_committed_ms": percentiles(commit),
		"first_queued_to_committed_ms": percentiles(firstWait), "max_seal_delay_ms": maxOf(firstWait),
		"plaintext_bytes": plain, "object_bytes": object, "manifest_bytes": manifests,
		"per_1000_requests": map[string]float64{
			"object_puts": per(o.Puts - ob.Puts), "object_part_uploads": per(o.PartUploads - ob.PartUploads), "object_completes": per(o.Completes - ob.Completes),
			"object_heads": per(o.Heads - ob.Heads), "object_gets": per(o.Gets - ob.Gets), "object_lists": per(o.Lists - ob.Lists),
			"bytes_written": per(o.BytesWritten - ob.BytesWritten), "bytes_read_back": per(o.BytesRead - ob.BytesRead),
			"key_generate": per(after.KeyOps["generate"] - b.KeyOps["generate"]), "key_unwrap": per(after.KeyOps["unwrap"] - b.KeyOps["unwrap"]),
		},
		"stored_bytes_per_day_at_this_rate": int64(float64(object+manifests) / seconds * 86400),
		"unit_price_inputs":                 "multiply object_puts (+part_uploads, completes) by the PUT-class price, heads/gets by the GET-class price, key_generate/key_unwrap by the KMS request price and stored_bytes_per_day by the storage price; prices are not embedded (they vary by region and over time)",
	}
}

func maxOf(v []int64) int64 {
	var m int64
	for _, x := range v {
		m = max(m, x)
	}
	return m
}

// custodySample reads custody for up to n of the traced records and
// returns observed -> local_durable and observed -> remote_committed: the
// consumption delays of a local_durable grant and of a commit-only one.
func (e *envelope) custodySample(traces []deliveryTrace, n int) map[string]any {
	var finals []deliveryTrace
	for _, tr := range traces {
		if isFinal(tr) {
			finals = append(finals, tr)
		}
	}
	sort.Slice(finals, func(i, j int) bool { return finals[i].ObservedAt.Before(finals[j].ObservedAt) })
	step := max(1, len(finals)/max(n, 1))
	var local, committed []int64
	notCommitted := 0
	for i := 0; i < len(finals); i += step {
		tr := finals[i]
		var c struct {
			Archive struct {
				State       string     `json:"state"`
				CommittedAt *time.Time `json:"committed_at"`
			} `json:"archive"`
		}
		if e.api("reader", "GET", "/v1/evidence/"+tr.EvidenceID+"/custody", nil, &c) != 200 || c.Archive.CommittedAt == nil {
			notCommitted++
			continue
		}
		local = append(local, msBetween(tr.ObservedAt, tr.LocalDurableAt))
		committed = append(committed, msBetween(tr.ObservedAt, *c.Archive.CommittedAt))
	}
	return map[string]any{"sampled": len(local) + notCommitted, "not_committed": notCommitted,
		"local_durable_consumption_ms": percentiles(local), "commit_only_consumption_ms": percentiles(committed)}
}

// escalationFollower reads escalation.raised events as a client would,
// from the start of the journal, keeping those observed at or after mark.
type escalationFollower struct {
	e      *envelope
	mark   time.Time
	stop   chan struct{}
	done   chan struct{}
	mu     sync.Mutex
	events []map[string]any
}

func (e *envelope) followEscalations(mark time.Time) *escalationFollower {
	f := &escalationFollower{e: e, mark: mark, stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(f.done)
		cursor := ""
		for {
			var page struct {
				Events []struct {
					RecordedAt time.Time `json:"recorded_at"`
					Data       struct {
						IncidentID       string    `json:"incident_id"`
						Reason           string    `json:"reason"`
						SourceObservedAt time.Time `json:"source_observed_at"`
						ObservedToEscMS  int64     `json:"observed_to_escalation_ms"`
						DurableToEscMS   int64     `json:"durable_to_escalation_ms"`
						Archive          string    `json:"archive"`
					} `json:"data"`
				} `json:"events"`
				NextCursor string `json:"next_cursor"`
			}
			path := "/v1/events?types=escalation.raised&limit=500&target=" + e.target + "&cursor=" + cursor
			if e.api("defender", "GET", path, nil, &page) == 200 {
				now := time.Now()
				f.mu.Lock()
				for _, ev := range page.Events {
					if ev.Data.SourceObservedAt.Before(mark) {
						continue
					}
					f.events = append(f.events, map[string]any{"incident": ev.Data.IncidentID, "reason": ev.Data.Reason, "archive": ev.Data.Archive,
						"observed_to_escalation_ms": ev.Data.ObservedToEscMS, "durable_to_escalation_ms": ev.Data.DurableToEscMS,
						"recorded_to_client_ms": now.Sub(ev.RecordedAt).Milliseconds()})
				}
				f.mu.Unlock()
				if page.NextCursor != "" {
					cursor = page.NextCursor
				}
				if len(page.Events) == 500 {
					continue
				}
			}
			select {
			case <-f.stop:
				return
			case <-time.After(250 * time.Millisecond):
			}
		}
	}()
	return f
}

func (f *escalationFollower) finish(qualifying int) map[string]any {
	time.Sleep(time.Second)
	close(f.stop)
	<-f.done
	var obs, dur, client []int64
	reasons := map[string]int{}
	for _, ev := range f.events {
		obs = append(obs, ev["observed_to_escalation_ms"].(int64))
		dur = append(dur, ev["durable_to_escalation_ms"].(int64))
		client = append(client, ev["recorded_to_client_ms"].(int64))
		reasons[ev["reason"].(string)]++
	}
	out := map[string]any{"qualifying_sent": qualifying, "escalations": len(f.events), "reasons": reasons,
		"observed_to_escalation_ms": percentiles(obs), "durable_to_escalation_ms": percentiles(dur), "recorded_to_client_receipt_ms": percentiles(append([]int64{}, client...))}
	if p := percentiles(obs); p != nil && p["p95"] > 0 {
		out["objective_p95_le_2000ms"] = p["p95"] <= 2000
	}
	return out
}

const sqliBody = "x=1 union select 2"

// sustained sends rate requests per second (4 KiB request, 4 KiB
// response, alternating gateways) for d, open-loop, plus one qualifying
// request per second; on proxy-v2 each qualifying request asserts its own
// source, so each opens an incident and escalates.
func (e *envelope) sustained(d time.Duration, rate int) map[string]any {
	e.t.Helper()
	time.Sleep(2 * time.Second)
	mark := time.Now()
	mon := e.monitor()
	esc := e.followEscalations(mark)
	body := bytes.Repeat([]byte("e"), 4096)
	interval := time.Second / time.Duration(rate)
	sem := make(chan struct{}, 1024)
	var mu sync.Mutex
	var lat []int64
	var responses, non2xx, skipped, qualifying, lateMax int64
	statuses := map[string]int{}
	start := time.Now()
	for i := 0; ; i++ {
		at := start.Add(time.Duration(i) * interval)
		if at.Sub(start) >= d {
			break
		}
		if w := time.Until(at); w > 0 {
			time.Sleep(w)
		} else {
			lateMax = max(lateMax, -w.Milliseconds())
		}
		reqs := []struct {
			method, path string
			body         []byte
			src          string
		}{{"POST", "/api/exchange", body, "192.0.2.10"}}
		if i%rate == 0 {
			q := i / rate
			reqs = append(reqs, struct {
				method, path string
				body         []byte
				src          string
			}{"POST", "/upload", []byte(sqliBody), fmt.Sprintf("fresh:198.18.%d.%d", q/250, q%250+1)})
			qualifying++
		}
		for _, r := range reqs {
			select {
			case sem <- struct{}{}:
			default:
				skipped++
				continue
			}
			go func(i int) {
				defer func() { <-sem }()
				code, dur := e.send(i, r.method, r.path, r.body, r.src)
				mu.Lock()
				defer mu.Unlock()
				if code != 0 {
					responses++
				}
				if code/100 != 2 {
					non2xx++
				}
				statuses[fmt.Sprintf("%s %d", r.path, code)]++
				if r.path == "/api/exchange" && code == 200 {
					lat = append(lat, dur.Milliseconds())
				}
			}(i)
		}
	}
	for i := 0; i < cap(sem); i++ {
		sem <- struct{}{}
	}
	sendWall := time.Since(start)
	traces := e.waitFinals(mark, int(responses), 5*time.Minute)
	drain, drained := e.waitArchived(10 * time.Minute)
	escalations := esc.finish(int(qualifying))
	resources := mon.finish()
	var durable []int64
	perMinute := map[int][]int64{}
	per10s := map[int][]int64{}
	over := 0
	finals := 0
	for _, tr := range traces {
		if !isFinal(tr) {
			continue
		}
		finals++
		ms := msBetween(tr.ObservedAt, tr.LocalDurableAt)
		durable = append(durable, ms)
		perMinute[int(tr.ObservedAt.Sub(mark)/time.Minute)] = append(perMinute[int(tr.ObservedAt.Sub(mark)/time.Minute)], ms)
		per10s[int(tr.ObservedAt.Sub(mark)/(10*time.Second))] = append(per10s[int(tr.ObservedAt.Sub(mark)/(10*time.Second))], ms)
		if ms > 500 {
			over++
		}
	}
	var minutes []map[string]any
	for m := 0; m < len(perMinute); m++ {
		if p := percentiles(perMinute[m]); p != nil {
			minutes = append(minutes, map[string]any{"minute": m, "n": p["n"], "p50": p["p50"], "p95": p["p95"], "max": p["max"]})
		}
	}
	stage10 := map[int]map[string][]int64{}
	for _, tr := range traces {
		if !isFinal(tr) {
			continue
		}
		b := int(tr.ObservedAt.Sub(mark) / (10 * time.Second))
		if stage10[b] == nil {
			stage10[b] = map[string][]int64{}
		}
		st := stage10[b]
		st["seal"] = append(st["seal"], msBetween(tr.CompletedAt, tr.SealedAt))
		st["queue"] = append(st["queue"], msBetween(tr.SealedAt, tr.PickedAt))
		st["commit"] = append(st["commit"], int64(tr.CommitMS))
		st["delivery"] = append(st["delivery"], msBetween(tr.PickedAt, tr.DeliveredAt))
	}
	var tenths []map[string]any
	for b := 0; b < len(per10s); b++ {
		if p := percentiles(per10s[b]); p != nil {
			row := map[string]any{"from_s": b * 10, "n": p["n"], "p50": p["p50"], "p95": p["p95"], "max": p["max"]}
			for k, v := range stage10[b] {
				if sp := percentiles(v); sp != nil {
					row[k+"_p95"] = sp["p95"]
				}
			}
			tenths = append(tenths, row)
		}
	}
	var byDelay []deliveryTrace
	for _, tr := range traces {
		if isFinal(tr) {
			byDelay = append(byDelay, tr)
		}
	}
	sort.Slice(byDelay, func(i, j int) bool {
		return byDelay[i].LocalDurableAt.Sub(byDelay[i].ObservedAt) > byDelay[j].LocalDurableAt.Sub(byDelay[j].ObservedAt)
	})
	var slowest []map[string]any
	for _, tr := range byDelay[:min(15, len(byDelay))] {
		slowest = append(slowest, map[string]any{"at_s": round2(tr.ObservedAt.Sub(mark).Seconds()), "gateway": tr.gateway, "durable_ms": msBetween(tr.ObservedAt, tr.LocalDurableAt),
			"capture_ms": msBetween(tr.ObservedAt, tr.CompletedAt), "seal_ms": msBetween(tr.CompletedAt, tr.SealedAt), "queue_ms": msBetween(tr.SealedAt, tr.PickedAt),
			"commit_ms": int64(tr.CommitMS), "delivery_ms": msBetween(tr.PickedAt, tr.DeliveredAt), "batch": tr.Batch})
	}
	var segEvents []map[string]any
	for _, a := range e.archiveTraces() {
		if !a.CommittedAt.Before(mark) {
			segEvents = append(segEvents, map[string]any{"records": a.Records, "sealed_s": round2(a.SealedAt.Sub(mark).Seconds()), "committed_s": round2(a.CommittedAt.Sub(mark).Seconds()),
				"build_ms": a.SealedAt.Sub(a.CreatedAt).Milliseconds()})
		}
	}
	dp := percentiles(durable)
	out := map[string]any{
		"duration_s": round2(d.Seconds()), "send_wall_s": round2(sendWall.Seconds()), "target_rate_per_s": rate, "qualifying_per_s": 1,
		"request_body_bytes": len(body), "response_body_bytes": len(body), "responses": responses, "non_2xx": non2xx, "status_counts": statuses, "first_errors": e.errors, "client_skipped": skipped,
		"dispatch_late_max_ms": lateMax, "achieved_rate_per_s": round2(float64(responses) / sendWall.Seconds()),
		"client_latency_ms": percentiles(lat), "final_records": finals,
		"observed_to_local_durable_ms": dp, "observed_to_local_durable_over_500ms": over, "per_minute": minutes, "per_10s": tenths, "slowest": slowest, "segment_events": segEvents,
		"stages": stageBreakdown(traces), "escalation": escalations,
		"archive_drain_after_last_record_s": round2(drain.Seconds()), "archive_drained": drained,
		"archive":     archiveSummary(e.archiveTraces(), mark, int(responses), sendWall.Seconds()),
		"consumption": e.custodySample(traces, 300), "resources": resources,
	}
	if dp != nil {
		out["objective_p95_le_500ms"] = dp["p95"] <= 500
	}
	return out
}

// burst sends n requests from workers concurrent workers over the
// gateways and reports delivery of the burst.
func (e *envelope) burst(n, workers int, method, path string, body []byte, oneGateway bool) map[string]any {
	time.Sleep(2 * time.Second)
	mark := time.Now()
	var mu sync.Mutex
	var lat []int64
	var last time.Time
	var wg sync.WaitGroup
	next := make(chan int)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				gw := i
				if oneGateway {
					gw = 0
				}
				p := path
				if strings.Contains(p, "%d") {
					p = fmt.Sprintf(path, i%10)
				}
				code, d := e.send(gw, method, p, body, "192.0.2.20")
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
	for i := 0; i < n; i++ {
		next <- i
	}
	close(next)
	wg.Wait()
	traces := e.waitFinals(mark, n, 4*time.Minute)
	b := burstSummary(traces, last)
	out := map[string]any{"requests": n, "concurrency": workers, "gateways": map[bool]int{true: 1, false: len(e.gws)}[oneGateway], "succeeded": len(lat),
		"client_latency_ms": percentiles(lat), "stages": stageBreakdown(traces), "burst": b}
	if n == 100 && body != nil && len(body) == 64<<10 {
		out["objective_first_usable_le_2000ms"] = b["first_usable_evidence_after_first_observation_ms"].(int64) <= 2000
		out["objective_all_finals_le_5000ms_after_last_response"] = b["all_finals_durable_after_last_client_response_ms"].(int64) <= 5000
	}
	return out
}

// streams runs sparse streams (20 concurrent, 20 chunks 250 ms apart) and
// a large download (64 MiB), reporting every record they produced.
func (e *envelope) streams() map[string]any {
	time.Sleep(2 * time.Second)
	mark := time.Now()
	var wg sync.WaitGroup
	var ok atomic.Int64
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if code, _ := e.send(i, "GET", "/stream?chunks=20&interval_ms=250", nil, "192.0.2.30"); code == 200 {
				ok.Add(1)
			}
		}(i)
	}
	wg.Wait()
	sparse := e.waitFinals(mark, 20, 2*time.Minute)
	time.Sleep(2 * time.Second)
	mark2 := time.Now()
	code, d := e.send(0, "GET", "/download?size=67108864", nil, "192.0.2.31")
	large := e.waitFinals(mark2, 1, 3*time.Minute)
	return map[string]any{
		"sparse": map[string]any{"streams": 20, "chunks_each": 20, "chunk_interval_ms": 250, "succeeded": ok.Load(), "stages": stageBreakdown(sparse)},
		"large":  map[string]any{"response_bytes": 64 << 20, "status": code, "client_ms": d.Milliseconds(), "stages": stageBreakdown(large)},
	}
}

func hostDescription() string {
	if runtime.GOOS == "linux" {
		read := func(path string) string { b, _ := os.ReadFile(path); return string(b) }
		osName, model, mem := "", "", ""
		for _, l := range strings.Split(read("/etc/os-release"), "\n") {
			if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
				osName = strings.Trim(v, `"`)
			}
		}
		for _, l := range strings.Split(read("/proc/cpuinfo"), "\n") {
			if k, v, ok := strings.Cut(l, ":"); ok && model == "" && (strings.TrimSpace(k) == "model name" || strings.TrimSpace(k) == "CPU part") {
				model = strings.TrimSpace(v)
			}
		}
		for _, l := range strings.Split(read("/proc/meminfo"), "\n") {
			if v, ok := strings.CutPrefix(l, "MemTotal:"); ok {
				mem = strings.TrimSpace(v)
			}
		}
		// The cgroup limits are the declared capacity in a container.
		limits := fmt.Sprintf("cgroup cpu.max %q, memory.max %q", strings.TrimSpace(read("/sys/fs/cgroup/cpu.max")), strings.TrimSpace(read("/sys/fs/cgroup/memory.max")))
		return fmt.Sprintf("linux/%s %s, %d CPUs visible, %s, MemTotal %s, %s, kernel %s, load average at start %s; all on loopback",
			runtime.GOARCH, model, runtime.NumCPU(), limits, mem, osName, strings.TrimSpace(read("/proc/sys/kernel/osrelease")), strings.TrimSpace(read("/proc/loadavg")))
	}
	cpu := cmdOut("sysctl", "-n", "machdep.cpu.brand_string")
	mem := cmdOut("sysctl", "-n", "hw.memsize")
	osv := cmdOut("sw_vers", "-productVersion")
	load := cmdOut("sysctl", "-n", "vm.loadavg")
	memGiB := 0.0
	if v, err := strconv.ParseFloat(strings.TrimSpace(mem), 64); err == nil {
		memGiB = v / (1 << 30)
	}
	return fmt.Sprintf("%s/%s %s, %d logical CPUs, %.0f GiB RAM, macOS %s, load average at start %s; processes not CPU-limited; all on loopback",
		runtime.GOOS, runtime.GOARCH, strings.TrimSpace(cpu), runtime.NumCPU(), memGiB, strings.TrimSpace(osv), strings.TrimSpace(load))
}

func cmdOut(name string, args ...string) string {
	out, _ := exec.Command(name, args...).Output()
	return string(out)
}

// TestE03Envelope measures the E03 live and archival envelope (SC-14) on
// real processes: light load, bursts over both gateways, concurrent 64 KiB
// uploads, sparse and large streams, and a sustained run of 4 KiB request
// and response pairs with qualifying requests, reporting durability and
// escalation distributions, archive segment delays and requests per 1,000
// requests, commit-only versus local-durable consumption, queues and
// resources. Opt in with SENTRY_E03_ENVELOPE=<report.json>;
// SENTRY_E03_ENVELOPE_TOPOLOGY two-gateway (default) or proxy-v2,
// SENTRY_E03_SUSTAINED (default 10m; 0s skips), SENTRY_E03_RATE (100),
// SENTRY_E03_RUNS (3), SENTRY_E03_SEGMENT_AGE_S (contract default),
// SENTRY_E03_WORKLOADS (comma list; default all).
func TestE03Envelope(t *testing.T) {
	dst := os.Getenv("SENTRY_E03_ENVELOPE")
	if dst == "" {
		t.Skip("set SENTRY_E03_ENVELOPE=<report.json> to measure the E03 envelope")
	}
	topo := os.Getenv("SENTRY_E03_ENVELOPE_TOPOLOGY")
	if topo == "" {
		topo = "two-gateway"
	}
	runs := envInt("SENTRY_E03_RUNS", 3)
	rate := envInt("SENTRY_E03_RATE", 100)
	sustainedFor := envDuration("SENTRY_E03_SUSTAINED", 10*time.Minute)
	want := map[string]bool{}
	for _, w := range strings.Split(os.Getenv("SENTRY_E03_WORKLOADS"), ",") {
		if w != "" {
			want[w] = true
		}
	}
	run := func(w string) bool { return len(want) == 0 || want[w] }
	catalog := "bbolt"
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
		catalog = "postgresql"
	}
	host := hostDescription()
	e := startEnvelope(t, topo, "e03-envelope", nil)
	segAge := envInt("SENTRY_E03_SEGMENT_AGE_S", 30)
	report := map[string]any{"format": "drost.sentry.e03-envelope.v1", "label": os.Getenv("SENTRY_E03_ENVELOPE_LABEL"), "topology": topo, "gateways": len(e.gws),
		"catalog": catalog, "archive": map[string]any{"adapter": "local (versioned directory on this host; not off-host)", "keys": "local ring", "segment_max_age_s": segAge, "segment_max_bytes": 64 << 20, "segment_max_records": 4096},
		"host": host, "clock": "one host clock for every process; gateway skew from platform health", "runs_per_short_workload": runs,
		"started_at_pt": time.Now().In(pacific()).Format("2006-01-02 15:04:05 MST")}
	write := func() {
		out, _ := json.MarshalIndent(report, "", "  ")
		os.WriteFile(dst, append(out, '\n'), 0o600)
	}
	if run("light") {
		var light []map[string]any
		for r := 0; r < runs; r++ {
			time.Sleep(2 * time.Second)
			mark := time.Now()
			var lat []int64
			for i := 0; i < 60; i++ {
				_, d := e.send(i, "GET", fmt.Sprintf("/api/items/%d", i%10), nil, "192.0.2.40")
				lat = append(lat, d.Milliseconds())
				time.Sleep(200 * time.Millisecond)
			}
			traces := e.waitFinals(mark, 60, 2*time.Minute)
			light = append(light, map[string]any{"requests": 60, "rate_per_s": 5, "client_latency_ms": percentiles(lat), "stages": stageBreakdown(traces)})
		}
		report["light"] = light
		write()
	}
	if run("burst") {
		var bursts []map[string]any
		for r := 0; r < runs; r++ {
			bursts = append(bursts, e.burst(500, 25, "GET", "/api/items/%d", nil, false))
		}
		report["burst_500"] = bursts
		write()
	}
	if run("uploads") {
		body := bytes.Repeat([]byte("s"), 64<<10)
		var uploads []map[string]any
		for r := 0; r < runs; r++ {
			uploads = append(uploads, e.burst(100, 100, "POST", "/upload", body, false))
		}
		report["uploads_64k"] = uploads
		write()
	}
	if run("streams") {
		var streams []map[string]any
		for r := 0; r < runs; r++ {
			streams = append(streams, e.streams())
		}
		report["streams"] = streams
		write()
	}
	if run("sustained") && sustainedFor > 0 {
		report["sustained"] = e.sustained(sustainedFor, rate)
		write()
	}
	report["finished_at_pt"] = time.Now().In(pacific()).Format("2006-01-02 15:04:05 MST")
	write()
	t.Logf("report written to %s", dst)
}

func pacific() *time.Location {
	loc, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		return time.UTC
	}
	return loc
}
