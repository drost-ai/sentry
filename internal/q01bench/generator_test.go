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

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
)

var cluster = contract.ClusterIncarnation(strings.Repeat("c", 64), "9d2643e6-2801-41b6-815c-f53dc14edde8")

const epoch = "q01benchepoch00000"

// genConfig is what the generator process needs; the parent passes it in
// the environment (SENTRY_Q01_GEN), never on a command line.
type genConfig struct {
	PlatformURL  string   `json:"platform_url"`
	GatewayURL   string   `json:"gateway_url"`
	Installation string   `json:"installation"`
	Target       string   `json:"target"`
	Tokens       []string `json:"tokens"`
	// Start is each producer's last sequence from an earlier generator.
	Start []uint64 `json:"start,omitempty"`
}

// genStats is the generator's running count, printed once a second.
type genStats struct {
	Sent       uint64   `json:"sent"`
	HTTP       uint64   `json:"http"`
	HTTPErrors uint64   `json:"http_errors"`
	Failed     uint64   `json:"failed"`
	Backlog    []int64  `json:"backlog_batches"`
	Seq        []uint64 `json:"seq"`
}

// gen is the open-loop load: each producer seals a batch every interval
// into its queue (as an agent seals into its spool) and a sender delivers
// what is queued, at most contract.MaxSensorBatchRecords per batch, as an
// agent does; HTTP requests go through the gateway at their own rate.
type gen struct {
	cfg      genConfig
	seq      [producers]atomic.Uint64
	sent     atomic.Uint64
	httpSent atomic.Uint64
	httpErrs atomic.Uint64
	failed   atomic.Uint64
	backlog  [producers]atomic.Int64
}

func (g *gen) stats() genStats {
	return genStats{Sent: g.sent.Load(), HTTP: g.httpSent.Load(), HTTPErrors: g.httpErrs.Load(), Failed: g.failed.Load(),
		Backlog: []int64{g.backlog[0].Load(), g.backlog[1].Load()}, Seq: []uint64{g.seq[0].Load(), g.seq[1].Load()}}
}

// TestQ01Generator is the generator process TestQ01Workload starts (with
// SENTRY_Q01_GEN set); it runs until its standard input closes.
func TestQ01Generator(t *testing.T) {
	raw := os.Getenv("SENTRY_Q01_GEN")
	if raw == "" {
		t.Skip("the Q-01 workload's generator process")
	}
	var cfg genConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	g := &gen{cfg: cfg}
	for p, s := range cfg.Start {
		g.seq[p].Store(s)
	}
	stop := make(chan struct{})
	go func() {
		io.Copy(io.Discard, os.Stdin)
		close(stop)
	}()
	done := g.run(stop)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	out := bufio.NewWriter(os.Stdout)
	for {
		select {
		case <-done:
			json.NewEncoder(out).Encode(g.stats())
			out.Flush()
			return
		case <-tick.C:
			json.NewEncoder(out).Encode(g.stats())
			out.Flush()
		}
	}
}

// run starts the load; the returned channel closes once it stopped.
func (g *gen) run(stop <-chan struct{}) <-chan struct{} {
	var wg sync.WaitGroup
	for p := 0; p < producers; p++ {
		client := apiclient.New(g.cfg.PlatformURL, g.cfg.Tokens[p], nil)
		queue := make(chan []contract.SensorRecord, 1<<14)
		wg.Add(2)
		go func(p int) { // seal
			defer wg.Done()
			defer close(queue)
			tick := time.NewTicker(batchInterval)
			defer tick.Stop()
			last := time.Now()
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				case now := <-tick.C:
					probe := now.Sub(last) >= escalateEvery*producers
					if probe {
						last = now
					}
					select {
					case queue <- g.batch(p, now, probe, n%int(10*time.Second/batchInterval) == 0):
						g.backlog[p].Add(1)
					default:
						g.failed.Add(1) // queue full: counted, never silent
					}
				}
			}
		}(p)
		go func(p int) { // deliver
			defer wg.Done()
			var carry []contract.SensorRecord
			for open := true; open || carry != nil; {
				recs := carry
				carry = nil
				if recs == nil {
					first, ok := <-queue
					if !ok {
						return
					}
					g.backlog[p].Add(-1)
					recs = first
				}
			more:
				for open {
					select {
					case next, ok := <-queue:
						if !ok {
							open = false
							break more
						}
						g.backlog[p].Add(-1)
						if len(recs)+len(next) > contract.MaxSensorBatchRecords {
							carry = next
							break more
						}
						recs = append(recs, next...)
					default:
						break more
					}
				}
				var receipt contract.ProducerBatchReceipt
				if err := client.Do(context.Background(), "POST", "/v1/sensor-producer/record-batches", contract.SensorBatch{Format: contract.FormatSensorBatch, Records: recs}, &receipt); err != nil {
					g.failed.Add(uint64(len(recs)))
					continue
				}
				for _, r := range receipt.Results {
					if r.Status != contract.BatchCommitted && r.Status != contract.BatchDuplicate {
						g.failed.Add(1)
					}
				}
				g.sent.Add(uint64(len(recs)))
			}
		}(p)
	}
	wg.Add(1)
	go func() { // HTTP through the gateway
		defer wg.Done()
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 64}}
		tick := time.NewTicker(time.Second / httpPerSecond)
		defer tick.Stop()
		var inflight sync.WaitGroup
		defer inflight.Wait()
		body := bytes.Repeat([]byte("q"), 180)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-tick.C:
				inflight.Add(1)
				go func(i int) {
					defer inflight.Done()
					resp, err := client.Post(g.cfg.GatewayURL+"/upload?n="+strconv.Itoa(i), "application/octet-stream", bytes.NewReader(body))
					if err != nil {
						g.httpErrs.Add(1)
						return
					}
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					g.httpSent.Add(1)
				}(i)
			}
		}
	}()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	return done
}

// batch returns one producer's records for one batch interval, observed
// at now, in the envelope's mix; probe adds an exec that escalates (a
// binary under /tmp, in a pod of its own), heartbeat a heartbeat (an
// agent's is every 10 s).
func (g *gen) batch(p int, now time.Time, probe, heartbeat bool) []contract.SensorRecord {
	n := sensorPerSecond / producers * int(batchInterval) / int(time.Second)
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
		Identity:     contract.EvidenceIdentity{Installation: g.cfg.Installation, Target: g.cfg.Target, Producer: producerName(p), Epoch: epoch, Sequence: seq},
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
