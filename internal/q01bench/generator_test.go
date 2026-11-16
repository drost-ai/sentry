package q01bench

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	sensorspool "github.com/drost-ai/sentry/internal/sensor/spool"
)

var cluster = contract.ClusterIncarnation(strings.Repeat("c", 64), "9d2643e6-2801-41b6-815c-f53dc14edde8")

const epoch = "q01benchepoch00000"

// genConfig is what the generator process needs; the parent passes it in
// the environment (SENTRY_Q01_GEN), never on a command line.
type genConfig struct {
	OfferSpanNS        int64                   `json:"offer_span_ns,omitempty"`
	DeliveryPauseFiles []string                `json:"delivery_pause_files,omitempty"`
	Outboxes           []generatorOutboxConfig `json:"outboxes,omitempty"`
	PlatformURL        string                  `json:"platform_url"`
	GatewayURL         string                  `json:"gateway_url"`
	Installation       string                  `json:"installation"`
	Target             string                  `json:"target"`
	Tokens             []string                `json:"tokens"`
	Load               load                    `json:"load"`
	// Ledger is the owner-only file the generator writes every offered
	// item to; Burst, when positive, makes it send that many concurrent
	// requests once instead of a steady load.
	Ledger string `json:"ledger"`
	// MaxOfferLagNS, when set, is offerLagAllowance in the generator process.
	MaxOfferLagNS int64 `json:"max_offer_lag_ns,omitempty"`
	Burst         int   `json:"burst,omitempty"`
	// Start is each producer's last sequence from an earlier generator.
	Start         []uint64 `json:"start,omitempty"`
	TerminalStart []uint64 `json:"terminal_start,omitempty"`
	History       bool     `json:"history,omitempty"`
	DrainSeconds  int      `json:"drain_seconds,omitempty"`
}

// genStats is the generator's running count, printed once a second.
type genStats struct {
	ScheduleStartedUnixNS int64      `json:"schedule_started_unix_ns,omitempty"`
	DeliveryResumeThrough []uint64   `json:"delivery_resume_through,omitempty"`
	DeliveryResumedUnixNS []int64    `json:"delivery_resumed_unix_ns,omitempty"`
	PauseObservedAt       *time.Time `json:"pause_observed_at,omitempty"`
	DeliveryPaused        []bool     `json:"delivery_paused,omitempty"`
	Terminal              []uint64   `json:"terminal_prefix"`
	Settled               []uint64   `json:"settled_prefix"`
	HistoryRetries        uint64     `json:"history_retries"`
	HistoryBroken         bool       `json:"history_broken"`
	Sent                  uint64     `json:"sent"`
	HTTP                  uint64     `json:"http"`
	HTTPErrors            uint64     `json:"http_errors"`
	Failed                uint64     `json:"failed"`
	Backlog               []int64    `json:"backlog_batches"`
	Seq                   []uint64   `json:"seq"`
	BurstDone             bool       `json:"burst_done,omitempty"`
	Final                 bool       `json:"final,omitempty"`
	Fatal                 string     `json:"fatal,omitempty"`
	OutboxBytes           []int64    `json:"outbox_bytes,omitempty"`
	PendingRecords        []int64    `json:"pending_records,omitempty"`
	DeliveryRetries       uint64     `json:"delivery_retries"`
}

// Ledger lines. A sealed sensor batch ("seal") names its producer, first
// sequence, count, observed time and probe sequence (0: none); a delivery
// ("ack") names the sequences it carried, when it was answered and the
// sequences the platform did not commit; an HTTP request ("h") names its
// send and response times, status and the gateway's request ID.
type ledgerLine struct {
	OfferSpanNS   int64    `json:"offer_span_ns,omitempty"`
	RequestBytes  int64    `json:"request_bytes,omitempty"`
	ResponseBytes int64    `json:"response_bytes,omitempty"`
	Due           int64    `json:"due,omitempty"`
	Base          int      `json:"base_n,omitempty"`
	K             string   `json:"k"`
	P             int      `json:"p,omitempty"`
	Q             uint64   `json:"q,omitempty"`
	N             int      `json:"n,omitempty"`
	O             int64    `json:"o,omitempty"`
	Probe         uint64   `json:"probe,omitempty"`
	T             int64    `json:"t,omitempty"`
	R             int64    `json:"r,omitempty"`
	S             int      `json:"s,omitempty"`
	ID            string   `json:"id,omitempty"`
	E             string   `json:"e,omitempty"`
	Bad           []uint64 `json:"bad,omitempty"`
}

type ledger struct {
	mu sync.Mutex
	w  *bufio.Writer
	f  *os.File
}

func openLedger(path string) (*ledger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	return &ledger{f: f, w: bufio.NewWriterSize(f, 1<<20)}, nil
}

func (l *ledger) add(x ledgerLine) {
	raw, _ := json.Marshal(x)
	l.mu.Lock()
	l.w.Write(raw)
	l.w.WriteByte('\n')
	l.mu.Unlock()
}

func (l *ledger) close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.w.Flush(); err != nil {
		return err
	}
	return l.f.Close()
}

// gen is the open-loop load: each producer seals a batch every interval
// into its queue (as an agent seals into its spool) and a sender delivers
// what is queued, at most contract.MaxSensorBatchRecords per batch, as an
// agent does; HTTP requests go through the gateway at their own rate.
type gen struct {
	scheduleStartedUnixNS atomic.Int64
	captureMu             [producers]sync.Mutex
	deliveryResumeThrough [producers]atomic.Uint64
	deliveryResumedUnixNS [producers]atomic.Int64
	deliveryPaused        [producers]atomic.Bool
	cfg                   genConfig
	led                   *ledger
	seq                   [producers]atomic.Uint64
	terminal              [producers]atomic.Uint64
	settled               [producers]atomic.Uint64
	historyRetries        atomic.Uint64
	historyBroken         atomic.Bool
	historyVerified       [producers]atomic.Bool
	sent                  atomic.Uint64
	httpSent              atomic.Uint64
	httpErrs              atomic.Uint64
	failed                atomic.Uint64
	backlog               [producers]atomic.Int64
	client                *http.Client
	historyCtx            context.Context
	requestCtx            context.Context
	outboxes              [producers]*sensorspool.Spool
	spoolBytes            [producers]atomic.Int64
	pendingRecords        [producers]atomic.Int64
	deliveryRetries       atomic.Uint64
	fatal                 atomic.Pointer[string]
	halt                  chan struct{}
	haltOnce              sync.Once
}

func (g *gen) stats() genStats {
	beforePause := [producers]bool{g.deliveryPaused[0].Load(), g.deliveryPaused[1].Load()}
	beforeResume := [producers]int64{g.deliveryResumedUnixNS[0].Load(), g.deliveryResumedUnixNS[1].Load()}
	s := genStats{Terminal: []uint64{g.terminal[0].Load(), g.terminal[1].Load()}, Settled: []uint64{g.settled[0].Load(), g.settled[1].Load()}, HistoryRetries: g.historyRetries.Load(), HistoryBroken: g.historyBroken.Load(), Sent: g.sent.Load(), HTTP: g.httpSent.Load(), HTTPErrors: g.httpErrs.Load(), Failed: g.failed.Load(),
		Backlog: []int64{g.backlog[0].Load(), g.backlog[1].Load()}, Seq: []uint64{g.seq[0].Load(), g.seq[1].Load()}, Fatal: g.fatalMessage(), OutboxBytes: []int64{g.spoolBytes[0].Load(), g.spoolBytes[1].Load()}, PendingRecords: []int64{g.pendingRecords[0].Load(), g.pendingRecords[1].Load()}, DeliveryRetries: g.deliveryRetries.Load()}
	if g.cfg.OfferSpanNS > 0 {
		s.ScheduleStartedUnixNS = g.scheduleStartedUnixNS.Load()
	}
	if len(g.cfg.DeliveryPauseFiles) > 0 {
		s.DeliveryPaused = []bool{beforePause[0] && g.deliveryPaused[0].Load(), beforePause[1] && g.deliveryPaused[1].Load()}
		now := time.Now().UTC()
		s.PauseObservedAt = &now
		s.DeliveryResumeThrough = make([]uint64, producers)
		s.DeliveryResumedUnixNS = make([]int64, producers)
		for p := range producers {
			through := g.deliveryResumeThrough[p].Load()
			after := g.deliveryResumedUnixNS[p].Load()
			if beforeResume[p] != 0 && beforeResume[p] == after {
				s.DeliveryResumeThrough[p] = through
				s.DeliveryResumedUnixNS[p] = after
			}
		}

	}
	return s
}

// TestQ01Generator is the generator process TestQ01Workload starts (with
// SENTRY_Q01_GEN set). It offers load until its standard input closes,
// then stops offering, delivers what it queued, waits for its requests in
// flight, and writes its last ledger lines and count.
func TestQ01Generator(t *testing.T) {
	raw := os.Getenv("SENTRY_Q01_GEN")
	if raw == "" {
		t.Skip("the Q-01 workload's generator process")
	}
	var cfg genConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.MaxOfferLagNS > 0 {
		offerLagAllowance = time.Duration(cfg.MaxOfferLagNS)
	}
	led, err := openLedger(cfg.Ledger)
	if err != nil {
		t.Fatal(err)
	}
	g := &gen{cfg: cfg, led: led, client: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 256}}}
	if cfg.Load.SensorPerSecond > 0 || len(cfg.Outboxes) != 0 {
		t.Cleanup(func() {
			for _, sp := range g.outboxes {
				if sp != nil {
					sp.Close()
				}
			}
		})
		if err := g.openDurableOutboxes(); err != nil {
			t.Fatal(err)
		}
	}
	if len(cfg.Start) > producers || len(cfg.TerminalStart) > producers {
		t.Fatal("too many producer prefixes")
	}
	for p, s := range cfg.Start {
		if g.outboxes[p] == nil {
			g.seq[p].Store(s)
		} else if s > g.seq[p].Load() {
			t.Fatal("parent sequence exceeds durable outbox allocation")
		}
	}
	for p, terminal := range cfg.TerminalStart {
		if terminal > g.seq[p].Load() {
			t.Fatal("terminal prefix exceeds allocated sequence")
		}
		g.terminal[p].Store(terminal)
	}
	stop := make(chan struct{})
	go func() {
		io.Copy(io.Discard, os.Stdin)
		close(stop)
	}()
	out := bufio.NewWriter(os.Stdout)
	emit := func(st genStats) {
		json.NewEncoder(out).Encode(st)
		out.Flush()
	}
	var done <-chan struct{}
	if cfg.Burst > 0 {
		g.burst(cfg.Burst)
		st := g.stats()
		st.BurstDone = true
		emit(st)
		<-stop
		closed := make(chan struct{})
		close(closed)
		if cfg.History {
			var h sync.WaitGroup
			for p := range producers {
				h.Add(1)
				go func(p int) { defer h.Done(); g.maintainHistory(p, closed) }(p)
			}
			h.Wait()
		}
		done = closed
	} else {
		done = g.run(stop)
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-done:
			if err := led.close(); err != nil {
				t.Fatal(err)
			}
			st := g.stats()
			st.Final = true
			emit(st)
			if err := g.validateHistoryFinal(); err != nil {
				t.Fatal(err)
			}
			return
		case <-tick.C:
			emit(g.stats())
		}
	}
}

// run starts the load; the returned channel closes once it stopped and
// drained.
func (g *gen) run(stop <-chan struct{}) <-chan struct{} {
	var wg sync.WaitGroup
	scheduleStart := time.Now()
	if g.cfg.OfferSpanNS > 0 {
		g.scheduleStartedUnixNS.Store(scheduleStart.UnixNano())
	}
	g.led.add(ledgerLine{K: "schedule", O: scheduleStart.UnixNano(), N: g.cfg.Load.SensorPerSecond, S: g.cfg.Load.HTTPPerSecond, OfferSpanNS: g.cfg.OfferSpanNS})
	g.halt = make(chan struct{})
	if g.fatalMessage() != "" {
		g.haltOnce.Do(func() { close(g.halt) })
	}
	merged := make(chan struct{})
	go func(source <-chan struct{}) {
		select {
		case <-source:
		case <-g.halt:
		}
		close(merged)
	}(stop)
	stop = merged
	deliveryCtx, cancelDelivery := context.WithCancel(context.Background())
	historyCtx, cancelHistory := context.WithCancel(context.Background())
	g.historyCtx, g.requestCtx = historyCtx, deliveryCtx
	allDone := make(chan struct{})
	go func() {
		defer cancelDelivery()
		defer cancelHistory()
		select {
		case <-allDone:
			return
		case <-stop:
		}
		if g.fatalMessage() != "" {
			return
		}
		total := time.Duration(g.cfg.DrainSeconds) * time.Second
		if total <= 0 {
			total = 60 * time.Second
		}
		// Reserve final history and flush time even for a short parent drain.
		// For the reference60s drain these are the existing45s/10s/5s budgets.
		flush := min(5*time.Second, total/6)
		history := min(10*time.Second, total/3)
		deliveryTimer := time.NewTimer(total - flush - history)
		historyTimer := time.NewTimer(total - flush)
		defer deliveryTimer.Stop()
		defer historyTimer.Stop()
		for {
			select {
			case <-allDone:
				return
			case <-deliveryTimer.C:
				cancelDelivery()
			case <-historyTimer.C:
				return
			}
		}
	}()
	for p := range producers {
		if g.cfg.Load.SensorPerSecond <= 0 && g.outboxes[p] == nil {
			continue
		}
		if g.outboxes[p] == nil {
			g.fail(fmt.Errorf("producer%d has no durable outbox", p))
			break
		}
		captureDone := make(chan struct{})
		if g.cfg.Load.SensorPerSecond > 0 {
			wg.Add(1)
			go func(p int) { defer wg.Done(); defer close(captureDone); g.captureDurable(p, scheduleStart, stop) }(p)
		} else {
			// Recovery still delivers captured work when new offering is off.
			close(captureDone)
		}
		wg.Add(1)
		go func(p int) { defer wg.Done(); g.deliverDurable(deliveryCtx, p, captureDone) }(p)
	}
	if rate := g.cfg.Load.HTTPPerSecond; rate > 0 {
		wg.Add(1)
		go func() { // HTTP through the gateway
			defer wg.Done()
			var inflight sync.WaitGroup
			defer inflight.Wait()
			for i := 0; ; i++ {
				due := scheduleStart.Add(time.Duration(i+1) * time.Second / time.Duration(rate))
				if !withinOfferSpan(g.cfg, scheduleStart, due) {
					return
				}
				_, ready, err := awaitOffer(stop, due)
				if err != nil {
					g.fail(err)
					return
				}
				if !ready {
					return
				}
				inflight.Add(1)
				go func(i int, due time.Time) { defer inflight.Done(); g.requestScheduled(i, g.cfg.Load.HTTPBytes, due) }(i, due)
			}
		}()
	}
	deliveryDone := make(chan struct{})
	go func() { wg.Wait(); cancelDelivery(); close(deliveryDone) }()
	var histories sync.WaitGroup
	if g.cfg.History {
		for p := range producers {
			histories.Add(1)
			go func(p int) { defer histories.Done(); g.maintainHistory(p, deliveryDone) }(p)
		}
	}
	go func() { <-deliveryDone; histories.Wait(); cancelHistory(); close(allDone) }()
	return allDone
}

// burst sends n concurrent requests at once and waits for every answer.
func (g *gen) burst(n int) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			g.request(i, g.cfg.Load.HTTPBytes)
		}(i)
	}
	close(start)
	wg.Wait()
}

// request sends one HTTP request in the configured mode and ledgers it.
func (g *gen) request(i, size int) { g.requestScheduled(i, size, time.Time{}) }
func (g *gen) requestScheduled(i, size int, due time.Time) {
	body := bytes.Repeat([]byte("q"), size)
	var req *http.Request
	var err error
	switch g.cfg.Load.HTTPMode {
	case modeUpload:
		req, err = http.NewRequest("POST", g.cfg.GatewayURL+"/upload?n="+strconv.Itoa(i), bytes.NewReader(body))
	case modeStream:
		pr, pw := io.Pipe()
		go func() { // chunked: four writes, no Content-Length
			for c := 0; c < 4; c++ {
				pw.Write(body[c*size/4 : (c+1)*size/4])
			}
			pw.Close()
		}()
		req, err = http.NewRequest("POST", g.cfg.GatewayURL+"/api/exchange?n="+strconv.Itoa(i), pr)
	default:
		req, err = http.NewRequest("POST", g.cfg.GatewayURL+"/api/exchange?n="+strconv.Itoa(i), bytes.NewReader(body))
	}
	line := ledgerLine{K: "h", T: time.Now().UnixNano(), RequestBytes: int64(size)}
	if !due.IsZero() {
		line.Due = due.UnixNano()
	}
	if err == nil {
		if g.requestCtx != nil {
			req = req.WithContext(g.requestCtx)
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		var resp *http.Response
		resp, err = g.client.Do(req)
		if err == nil {
			line.S, line.ID = resp.StatusCode, resp.Header.Get("Sentry-Request-Id")
			readBytes, readErr := io.Copy(io.Discard, resp.Body)
			line.ResponseBytes = readBytes
			closeErr := resp.Body.Close()
			if readErr != nil {
				err = readErr
			} else if closeErr != nil {
				err = closeErr
			}
			if err == nil && (g.cfg.Load.HTTPMode == modeExchange || g.cfg.Load.HTTPMode == modeStream) && (resp.StatusCode != http.StatusOK || readBytes != int64(size)) {
				err = fmt.Errorf("reference exchange answered status%d with%d bytes; expected200 and%d bytes", resp.StatusCode, readBytes, size)
			}
		}
	}
	line.R = time.Now().UnixNano()
	if err != nil {
		line.E = err.Error()
		g.httpErrs.Add(1)
	} else {
		g.httpSent.Add(1)
	}
	g.led.add(line)
}

// batch returns one producer's n records for one batch interval, observed
// at now, in the envelope's mix; probe adds an exec that escalates (a
// binary under /tmp, in a pod of its own) at index n, heartbeat a
// heartbeat (an agent's is every 10 s).
func (g *gen) batch(p, n int, now time.Time, probe, heartbeat bool) []contract.SensorRecord {
	out := make([]contract.SensorRecord, 0, n+2)
	for i := 0; i < n; i++ {
		var r contract.SensorRecord
		switch x := i * 1000 / n; {
		case x < 715:
			r = g.logFragment(p, now)
		case x < 813:
			r = g.socket(p, now)
		case x < 906:
			r = g.exit(p, now)
		default:
			r = g.exec(p, now, "/usr/bin/curl", "")
		}
		out = append(out, r)
	}
	if probe {
		out = append(out, g.exec(p, now, "/tmp/q01-probe", newUUID()))
	}
	if heartbeat {
		out = append(out, g.heartbeat(p, now))
	}
	return out
}

func producerName(p int) string { return fmt.Sprintf("q01-node-%d", p) }

func nodeUID(p int) string { return fmt.Sprintf("%08d-4708-415c-bb8f-fd7322eb5a14", p+1) }

func (g *gen) base(p int, kind string, now time.Time) contract.SensorRecord {
	occurred := now.Add(-time.Millisecond)
	seq := g.seq[p].Add(1)
	return contract.SensorRecord{
		Format:       contract.FormatSensorRecord,
		Identity:     contract.EvidenceIdentity{Installation: g.cfg.Installation, Target: g.cfg.Target, Producer: producerName(p), Epoch: g.cfg.sourceEpoch(p), Sequence: seq},
		Kind:         kind,
		Source:       contract.SensorSourceInfo{Collector: "tetragon", CollectorVersion: "v1.7.1", PolicyRevision: strings.Repeat("a", 64), NativeID: fmt.Sprintf("%s:%d", kind, seq)},
		Scope:        contract.SensorScope{Cluster: cluster, NodeUID: nodeUID(p), NodeName: producerName(p), BootID: "c1652f5a-7b36-4f26-8287-e1a0303a2f7e"},
		Workload:     &contract.WorkloadRef{Attribution: contract.AttributionMetadata, Namespace: "e05-app-a", PodUID: "28d64e45-61d4-4593-b454-95b142203ce4", PodName: "e05-load", ContainerID: "containerd://" + strings.Repeat("9", 64), ContainerName: "load"},
		Times:        contract.SensorTimes{OccurredAt: &occurred, OccurredClock: contract.ClockNodeRealtime, ObservedAt: now, SealedAt: now},
		Completeness: contract.Completeness{Status: contract.CompletenessComplete},
	}
}

func (g *gen) exec(p int, now time.Time, binary, pod string) contract.SensorRecord {
	r := g.base(p, contract.SensorProcessExec, now)
	if pod != "" {
		r.Workload.PodUID, r.Workload.PodName = pod, "e05-esc"
	}
	id := fmt.Sprintf("exec-%d-%d", p, r.Identity.Sequence)
	r.Exec = &contract.ProcessExec{Process: contract.ProcessRef{ExecID: id, PID: 20292, Binary: binary}, Parent: &contract.ProcessRef{ExecID: "parent-" + id, PID: 20291, Binary: "/bin/sh"},
		Acquisition: contract.AcquireKernelEvent, Argv: []byte(binary + " -s http://e05-srv:8080/load"), ArgvForm: contract.ArgvJoinedLossy}
	return r
}

func (g *gen) exit(p int, now time.Time) contract.SensorRecord {
	r := g.base(p, contract.SensorProcessExit, now)
	status := int32(0)
	r.Exit = &contract.ProcessExit{Process: contract.ProcessRef{ExecID: fmt.Sprintf("exit-%d-%d", p, r.Identity.Sequence), PID: 20292, Binary: "/usr/bin/curl"}, Status: &status, OutcomeKnown: true}
	return r
}

func (g *gen) socket(p int, now time.Time) contract.SensorRecord {
	r := g.base(p, contract.SensorSocket, now)
	r.Socket = &contract.SocketEvent{Process: &contract.ProcessRef{ExecID: "sock-proc", PID: 20292, Binary: "/usr/bin/curl"}, Semantics: "connect_attempt", Protocol: "tcp", Family: "inet",
		LocalAddr: "10.244.1.9", LocalPort: uint16(30000 + r.Identity.Sequence%30000), RemoteAddr: "10.96.0.17", RemotePort: 8080, AddressView: "socket_pre_nat", Direction: "outbound",
		Cookie: strconv.FormatUint(r.Identity.Sequence, 10)}
	return r
}

var logLine = bytes.Repeat([]byte("q01 load log line with a request id and timing fields "), logContentBytes/55+1)[:logContentBytes]

func (g *gen) logFragment(p int, now time.Time) contract.SensorRecord {
	r := g.base(p, contract.SensorLogFragment, now)
	sum := sha256.Sum256(logLine)
	ts := now.Add(-2 * time.Millisecond)
	r.LogFrag = &contract.LogFragment{File: contract.LogFileRef{Path: "/var/log/pods/e05-app-a_e05-log_28d64e45-61d4-4593-b454-95b142203ce4/log/0.log", Device: 2049, Inode: 7454,
		Generation: "lg_" + strings.Repeat("ab", 16), Offset: int64(r.Identity.Sequence) * int64(len(logLine)+40), Length: int64(len(logLine) + 40)},
		Stream: "stdout", Tag: "F", Timestamp: &ts, Content: logLine, LastChunk: true, LineSHA256: hex.EncodeToString(sum[:])}
	return r
}

func (g *gen) heartbeat(p int, now time.Time) contract.SensorRecord {
	r := g.base(p, contract.SensorHeartbeat, now)
	r.Workload = nil
	var planes []contract.PlaneStatus
	for _, pl := range []string{contract.PlaneProcess, contract.PlaneFlow, contract.PlaneLog} {
		planes = append(planes, contract.PlaneStatus{Plane: pl, State: contract.SourceAvailable, CounterEpoch: "ctr00001", LossKnown: true, LastEventAt: &now})
	}
	r.Heartbeat = &contract.SensorHeartbeatInfo{IntervalSeconds: 10, Planes: planes, SpoolMaxBytes: 1 << 30}
	return r
}

func newUUID() string {
	var x [16]byte
	rand.Read(x[:])
	x[6], x[8] = x[6]&0x0f|0x40, x[8]&0x3f|0x80
	h := hex.EncodeToString(x[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
