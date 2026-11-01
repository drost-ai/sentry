package q01bench

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// maxDatasetSize is the lead's cap on the synthetic dataset.
const maxDatasetSize = 3 << 30

// TestQ01Workload runs the cases named by SENTRY_Q01_CASES (default
// ingest,expiry,mixed), each SENTRY_Q01_SECONDS long (default 180; mixed
// adds the retention period before it), writing owner-only results under
// the directory SENTRY_Q01_BENCH names. It needs the PostgreSQL catalog
// (SENTRY_TEST_CATALOG=postgresql) and is skipped otherwise. The load
// runs in a separate generator process (TestQ01Generator), so the
// platform's CPU, allocation and GC figures are its own (the gateway runs
// in the platform's process here, unlike a deployment).
//
//   - ingest: sensor and HTTP evidence and detection, nothing eligible
//     for expiry;
//   - expiry: input quiet, retention expiring what ingest committed
//     (applied once all of it is past the retention period);
//   - mixed: input on, with retention expiring records once they are
//     60 s old (the minimum period).
//
// A case stops when the free space where the results go falls under
// SENTRY_Q01_MIN_FREE_GB (default 20). SENTRY_Q01_PROFILE=0 skips the CPU
// profiles and SENTRY_Q01_DIAG=0 the
// writer diagnostics and activity sampling (the controls for their
// overhead).
func TestQ01Workload(t *testing.T) {
	out := os.Getenv("SENTRY_Q01_BENCH")
	if out == "" {
		t.Skip("set SENTRY_Q01_BENCH to an output directory to run the Q-01 diagnostic workload")
	}
	if os.Getenv("SENTRY_TEST_CATALOG") != "postgresql" {
		t.Fatal("the Q-01 workload runs on the PostgreSQL catalog (SENTRY_TEST_CATALOG=postgresql)")
	}
	cases := strings.Split(envOr("SENTRY_Q01_CASES", "ingest,expiry,mixed"), ",")
	seconds, _ := strconv.Atoi(envOr("SENTRY_Q01_SECONDS", "180"))
	minFreeGB, err := strconv.Atoi(envOr("SENTRY_Q01_MIN_FREE_GB", "20"))
	if err != nil || minFreeGB < 1 {
		t.Fatalf("SENTRY_Q01_MIN_FREE_GB must be a positive number of GiB")
	}
	caseLen := time.Duration(seconds) * time.Second
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	b := newBench(t, out)
	b.minFree = int64(minFreeGB) << 30
	defer b.stopLoad()
	for _, c := range cases {
		switch c {
		case "ingest":
			b.run("ingest", caseLen, true, false)
		case "expiry":
			// Everything committed so far is eligible once the input has
			// been quiet for the retention period, so the case measures
			// retention draining a backlog it can see whole.
			b.stopLoad()
			if !b.retained {
				time.Sleep(time.Duration(contract.MinRetentionSeconds) * time.Second)
			}
			b.applyRetention(t)
			b.run("expiry", caseLen, false, true)
		case "mixed":
			b.applyRetention(t)
			// The first retention period only fills the catalog with
			// records that are not yet eligible.
			b.startLoad()
			time.Sleep(time.Duration(contract.MinRetentionSeconds) * time.Second)
			b.run("mixed", caseLen, true, true)
		default:
			t.Fatalf("unknown case %q", c)
		}
	}
	b.stopLoad()
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

type bench struct {
	t         *testing.T
	out       string
	env       *testenv.Env
	cfg       genConfig
	custodian *apiclient.Client
	retained  bool
	profile   bool
	diag      bool
	minFree   int64 // bytes

	loadMu sync.Mutex
	proc   *exec.Cmd
	stdin  io.WriteCloser
	read   sync.WaitGroup
	statMu sync.Mutex
	stat   genStats
	cursor uint64
}

func newBench(t *testing.T, out string) *bench {
	diag := os.Getenv("SENTRY_Q01_DIAG") != "0"
	writerdiag.Enable(diag)
	t.Cleanup(func() { writerdiag.Enable(false) })
	env := testenv.Start(t, testenv.Options{})
	b := &bench{t: t, out: out, env: env, profile: os.Getenv("SENTRY_Q01_PROFILE") != "0", diag: diag,
		cfg: genConfig{PlatformURL: env.PlatformURL(), GatewayURL: env.GatewayURL(), Installation: env.Store().Installation(), Target: testenv.Target}}
	ctx := context.Background()
	admin := env.AdminClient()
	for i := 0; i < producers; i++ {
		name := producerName(i)
		req := contract.SensorSourceRequest{Target: testenv.Target, Producer: name, Cluster: cluster, NodeUID: nodeUID(i), NodeName: name,
			Kinds: []string{contract.SensorProcessExec, contract.SensorProcessExit, contract.SensorSocket, contract.SensorLogFragment, contract.SensorGap, contract.SensorHeartbeat}}
		if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", req, nil); err != nil {
			t.Fatalf("source %s: %v", name, err)
		}
		var issued contract.IssuedCredential
		if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: name, Role: contract.RoleSensor, Target: testenv.Target, Producer: name}, &issued); err != nil {
			t.Fatalf("credential %s: %v", name, err)
		}
		if err := apiclient.New(env.PlatformURL(), issued.Token, nil).Do(ctx, "POST", "/v1/sensor-producer/epochs", contract.ProducerEpochRequest{Epoch: epoch}, nil); err != nil {
			t.Fatalf("epoch %s: %v", name, err)
		}
		b.cfg.Tokens = append(b.cfg.Tokens, issued.Token)
	}
	var issued contract.IssuedCredential
	if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "q01-custodian", Role: contract.RoleCustodian}, &issued); err != nil {
		t.Fatal(err)
	}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", contract.GrantSpec{Principal: issued.Principal.PrincipalID, Targets: []string{testenv.Target},
		Capabilities: []string{contract.CapRetentionAdminister}, Constraints: contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 1,
			MaxImpactFraction: 0.1, OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 600, MaxPredicateConditions: 4}}, nil); err != nil {
		t.Fatal(err)
	}
	b.custodian = apiclient.New(env.PlatformURL(), issued.Token, nil)
	// Every generated record kind must pass the platform's own decoding.
	g := &gen{cfg: b.cfg}
	for _, r := range g.batch(0, time.Now(), true, true) {
		if err := r.Validate(); err != nil {
			t.Fatalf("generated %s record: %v", r.Kind, err)
		}
	}
	return b
}

// applyRetention applies the minimum retention period to the target.
func (b *bench) applyRetention(t *testing.T) {
	if b.retained {
		return
	}
	b.retained = true
	ctx := context.Background()
	spec := contract.RetentionPolicySpec{Format: contract.FormatRetentionPolicy, Target: testenv.Target, Enabled: true,
		RawSeconds: contract.MinRetentionSeconds, DerivedSeconds: contract.MinRetentionSeconds,
		Scope: contract.RetentionScope{Installation: testenv.Installation, CatalogID: b.env.Store().CatalogID()}}
	var plan contract.RetentionPlan
	if err := b.custodian.Do(ctx, "POST", "/v1/retention/plans", contract.RetentionPlanRequest{Policy: spec}, &plan); err != nil {
		t.Fatal(err)
	}
	if err := b.custodian.Do(ctx, "PUT", "/v1/retention/policies/"+testenv.Target, contract.ApplyRetentionRequest{PlanID: plan.PlanID, Reason: "Q-01 diagnostic workload"}, nil); err != nil {
		t.Fatal(err)
	}
}

// startLoad starts the generator process (this test binary running
// TestQ01Generator); its configuration, tokens included, goes in its
// environment.
func (b *bench) startLoad() {
	b.loadMu.Lock()
	defer b.loadMu.Unlock()
	if b.proc != nil {
		return
	}
	raw, _ := json.Marshal(b.cfg)
	cmd := exec.Command(os.Args[0], "-test.run=^TestQ01Generator$", "-test.count=1")
	cmd.Env = append(os.Environ(), "SENTRY_Q01_GEN="+string(raw), "SENTRY_Q01_BENCH=")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		b.t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		b.t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		b.t.Fatal(err)
	}
	b.proc, b.stdin = cmd, stdin
	b.statMu.Lock()
	b.stat = genStats{}
	b.statMu.Unlock()
	b.read.Add(1)
	go func() {
		defer b.read.Done()
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			var st genStats
			if json.Unmarshal(sc.Bytes(), &st) == nil {
				b.statMu.Lock()
				b.stat = st
				b.statMu.Unlock()
			}
		}
	}()
}

// stopLoad stops the generator and waits for its final count.
func (b *bench) stopLoad() {
	b.loadMu.Lock()
	defer b.loadMu.Unlock()
	if b.proc == nil {
		return
	}
	b.stdin.Close()
	b.read.Wait()
	b.proc.Wait()
	b.proc = nil
	// A later generator continues each producer's sequence.
	b.cfg.Start = b.stats().Seq
}

func (b *bench) stats() genStats {
	b.statMu.Lock()
	defer b.statMu.Unlock()
	return b.stat
}

func (b *bench) run(name string, d time.Duration, load, expiring bool) {
	t := b.t
	dir := filepath.Join(b.out, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if load {
		b.startLoad()
	} else {
		b.stopLoad()
	}
	st := b.env.Store()
	writerdiag.Reset()
	ret0 := b.env.Platform.Retention.Stats()
	var ms0, ms1 runtime.MemStats
	runtime.ReadMemStats(&ms0)
	commits0, reads0, writes0, writer0 := st.Commits(), st.BackendReads(), st.BackendWrites(), st.WriterTime()
	gen0 := b.stats()
	pg0 := b.pgStats()
	rt0 := runtimeHists()
	sampling := make(chan struct{})
	sampled := make(chan map[string]any, 1)
	go func() {
		if !b.diag {
			sampled <- nil
			return
		}
		sampled <- b.sampleWriter(sampling)
	}()
	start := time.Now()
	profAt, profLen := d/2-30*time.Second, 60*time.Second
	if profAt < 0 {
		profAt, profLen = 0, d
	}
	guard := ""
	profiled := false
	for elapsed := time.Duration(0); elapsed < d; elapsed = time.Since(start) {
		if b.profile && !profiled && elapsed >= profAt {
			profiled = true
			go b.cpuProfile(filepath.Join(dir, "cpu.pprof"), profLen)
		}
		if size := b.dbSize(); size > maxDatasetSize {
			guard = fmt.Sprintf("dataset %d bytes past %d", size, maxDatasetSize)
			break
		}
		var fs syscall.Statfs_t
		if syscall.Statfs(b.out, &fs) == nil && int64(fs.Bavail)*int64(fs.Bsize) < b.minFree {
			guard = fmt.Sprintf("free disk under %d bytes", b.minFree)
			break
		}
		time.Sleep(5 * time.Second)
	}
	elapsed := time.Since(start)
	snap := writerdiag.Take()
	runtime.ReadMemStats(&ms1)
	rt1 := runtimeHists()
	close(sampling)
	writerSamples := <-sampled
	ret1 := b.env.Platform.Retention.Stats()
	heap, _ := os.OpenFile(filepath.Join(dir, "heap.pprof"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	pprof.Lookup("allocs").WriteTo(heap, 0)
	heap.Close()
	lat := b.latencies(start)
	gen1 := b.stats()
	res := map[string]any{
		"case": name, "seconds": elapsed.Seconds(), "load": load, "retention_on": expiring, "guard": guard,
		"offered": map[string]any{"sensor_per_s": sensorPerSecond, "http_per_s": httpPerSecond},
		"delivered": map[string]any{"sensor_records": gen1.Sent - gen0.Sent, "http_requests": gen1.HTTP - gen0.HTTP, "failed_records": gen1.Failed - gen0.Failed,
			"http_errors": gen1.HTTPErrors - gen0.HTTPErrors, "queued_batches_end": gen1.Backlog},
		"profiled": b.profile, "diagnostics": b.diag,
		"latency": lat,
		"store": map[string]any{"commits": st.Commits() - commits0, "backend_reads": st.BackendReads() - reads0, "backend_writes": st.BackendWrites() - writes0,
			"writer_time_s": (st.WriterTime() - writer0).Seconds(), "group": st.GroupCommitStats()},
		"retention": map[string]any{"raw_expired": ret1.RawExpired - ret0.RawExpired, "derived_expired": ret1.DerivedExpired - ret0.DerivedExpired,
			"intent_rows": ret1.IntentRows - ret0.IntentRows, "transactions": ret1.Transactions - ret0.Transactions, "writer_time_s": (ret1.WriterTime - ret0.WriterTime).Seconds(),
			"max_hold_ms": ret1.MaxHold.Milliseconds(), "batch_end": ret1.Batch},
		"go": map[string]any{"alloc_bytes_per_s": float64(ms1.TotalAlloc-ms0.TotalAlloc) / elapsed.Seconds(), "mallocs_per_s": float64(ms1.Mallocs-ms0.Mallocs) / elapsed.Seconds(),
			"gc_cycles": ms1.NumGC - ms0.NumGC, "gc_pause_ms": float64(ms1.PauseTotalNs-ms0.PauseTotalNs) / 1e6, "gc_cpu_fraction": ms1.GCCPUFraction,
			"heap_inuse_bytes": ms1.HeapInuse, "gomaxprocs": runtime.GOMAXPROCS(0), "num_cpu": runtime.NumCPU()},
		"runtime":           diffHists(rt0, rt1),
		"postgresql_writer": writerSamples,
		"postgresql_before": pg0, "postgresql_after": b.pgStats(),
	}
	write(t, filepath.Join(dir, "summary.json"), res)
	write(t, filepath.Join(dir, "writer.json"), snap)
	t.Logf("case %s: %.0f s, %d sensor records, %d HTTP; durable p95 sensor %v HTTP %v; escalation p95 %v; retention %d raw expired; guard %q",
		name, elapsed.Seconds(), gen1.Sent-gen0.Sent, gen1.HTTP-gen0.HTTP, lat["sensor_durable_p95_ms"], lat["http_durable_p95_ms"], lat["observed_to_escalation_p95_ms"], ret1.RawExpired-ret0.RawExpired, guard)
	if guard != "" {
		t.Fatalf("guard stopped case %s: %s", name, guard)
	}
}

func (b *bench) cpuProfile(path string, d time.Duration) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	if pprof.StartCPUProfile(f) != nil {
		return
	}
	time.Sleep(d)
	pprof.StopCPUProfile()
}

// latencies reads the journal since the last case: observed→durable for
// sensor and HTTP records, and the escalations' own timings.
func (b *bench) latencies(since time.Time) map[string]any {
	var sensor, httpRec, esc, escDurable []float64
	after := b.cursor
	for {
		events, next, _, _, err := b.env.Store().ReadEvents(after, 4096, 1<<26, func(*contract.Event) bool { return true })
		if err != nil {
			b.t.Fatal(err)
		}
		for _, ev := range events {
			if ev.RecordedAt.Before(since) {
				continue
			}
			switch ev.Type {
			case contract.EventSensorRecorded:
				var d contract.SensorEventData
				if json.Unmarshal(ev.Data, &d) == nil {
					sensor = append(sensor, ms(d.LocalDurableAt.Sub(d.ObservedAt)))
				}
			case contract.EventObservationRecorded:
				var d contract.ObservationEventData
				if json.Unmarshal(ev.Data, &d) == nil && !d.Probe {
					httpRec = append(httpRec, ms(d.LocalDurableAt.Sub(d.ObservedAt)))
				}
			case contract.EventEscalationRaised:
				var d contract.EscalationEventData
				if json.Unmarshal(ev.Data, &d) == nil {
					esc, escDurable = append(esc, float64(d.ObservedToEscMS)), append(escDurable, float64(d.DurableToEscMS))
				}
			}
		}
		if len(events) == 0 || next == after {
			break
		}
		after = next
	}
	b.cursor = after
	out := map[string]any{"sensor_records": len(sensor), "http_records": len(httpRec), "escalations": len(esc)}
	for name, v := range map[string][]float64{"sensor_durable": sensor, "http_durable": httpRec, "observed_to_escalation": esc, "durable_to_escalation": escDurable} {
		sort.Float64s(v)
		for _, q := range []float64{0.5, 0.95, 0.99} {
			out[fmt.Sprintf("%s_p%d_ms", name, int(q*100))] = pct(v, q)
		}
	}
	return out
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func pct(v []float64, q float64) float64 {
	if len(v) == 0 {
		return 0
	}
	return v[min(len(v)-1, int(q*float64(len(v))))]
}

func write(t *testing.T, path string, v any) {
	data, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// pgStats reads the catalog database's size, configuration and table
// statistics (n_live_tup and n_dead_tup are PostgreSQL's estimates).
func (b *bench) pgStats() map[string]any {
	conn, err := pgx.Connect(context.Background(), b.env.PG.OwnerDSN)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer conn.Close(context.Background())
	out := map[string]any{}
	var version string
	var dbSize, wal int64
	conn.QueryRow(context.Background(), "SELECT version(), pg_database_size(current_database()), pg_wal_lsn_diff(pg_current_wal_lsn(), '0/0')::bigint").Scan(&version, &dbSize, &wal)
	out["version"], out["database_bytes"], out["wal_lsn_bytes"] = version, dbSize, wal
	settings := map[string]string{}
	rows, err := conn.Query(context.Background(), "SELECT name, setting || coalesce(unit, '') FROM pg_settings WHERE name IN ('shared_buffers','synchronous_commit','fsync','wal_level','max_wal_size','checkpoint_timeout','autovacuum','autovacuum_vacuum_scale_factor','work_mem','effective_cache_size','max_connections','wal_sync_method','full_page_writes','wal_buffers','wal_compression')")
	if err == nil {
		for rows.Next() {
			var k, v string
			rows.Scan(&k, &v)
			settings[k] = v
		}
		rows.Close()
	}
	out["settings"] = settings
	var tables []map[string]any
	rows, err = conn.Query(context.Background(), "SELECT s.schemaname||'.'||s.relname, pg_total_relation_size(s.relid), pg_relation_size(s.relid), pg_indexes_size(s.relid), s.n_live_tup, s.n_dead_tup, s.n_tup_ins, s.n_tup_upd, s.n_tup_del, s.autovacuum_count, s.vacuum_count FROM pg_stat_user_tables s ORDER BY 2 DESC LIMIT 6")
	if err == nil {
		for rows.Next() {
			var name string
			var total, heap, idx, live, dead, ins, upd, del, av, v int64
			rows.Scan(&name, &total, &heap, &idx, &live, &dead, &ins, &upd, &del, &av, &v)
			tables = append(tables, map[string]any{"table": name, "total_bytes": total, "heap_bytes": heap, "index_bytes": idx, "live_tuples_estimate": live, "dead_tuples_estimate": dead,
				"inserted": ins, "updated": upd, "deleted": del, "autovacuums": av, "vacuums": v})
		}
		rows.Close()
	}
	out["tables"] = tables
	// Rows by bucket: the value length, its stored (compressed or
	// out-of-line) size, and the rows whose value went to TOAST.
	var purposes []map[string]any
	rows, err = conn.Query(context.Background(), "SELECT bucket, count(*), sum(length(key)), sum(length(value)), sum(pg_column_size(value)), count(*) FILTER (WHERE pg_column_size(value) > 2000) FROM "+
		pgx.Identifier{"sentry_" + strings.ReplaceAll(testenv.Installation, "-", "_"), "catalog_entries"}.Sanitize()+" GROUP BY bucket ORDER BY 4 DESC LIMIT 40")
	if err != nil {
		out["rows_by_bucket_error"] = err.Error()
	} else {
		for rows.Next() {
			var bucket string
			var n, keyBytes, valueBytes, stored, large int64
			rows.Scan(&bucket, &n, &keyBytes, &valueBytes, &stored, &large)
			purposes = append(purposes, map[string]any{"bucket": bucket, "rows": n, "key_bytes": keyBytes, "value_bytes": valueBytes, "stored_value_bytes": stored, "values_over_2000": large})
		}
		rows.Close()
	}
	out["rows_by_bucket"] = purposes
	return out
}

func (b *bench) dbSize() int64 {
	conn, err := pgx.Connect(context.Background(), b.env.PG.OwnerDSN)
	if err != nil {
		return 0
	}
	defer conn.Close(context.Background())
	var n int64
	conn.QueryRow(context.Background(), "SELECT pg_database_size(current_database())").Scan(&n)
	return n
}

// sampleWriter samples pg_stat_activity 20 times a second until stop and
// counts what the catalog writer's backend was doing: the writer's is the
// only transaction holding a transaction ID (its ownership check locks a
// row). "idle in transaction" is the server waiting for the platform; an
// active backend with no wait event is running on the server's CPU.
func (b *bench) sampleWriter(stop <-chan struct{}) map[string]any {
	// Only a superuser sees another role's activity.
	conn, err := pgx.Connect(context.Background(), b.env.PGServer.SuperDSN(b.env.PG.Name))
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer conn.Close(context.Background())
	counts := map[string]int{}
	samples, none := 0, 0
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return map[string]any{"samples": samples, "no_writer_transaction": none, "writer_states": counts}
		case <-tick.C:
		}
		rows, err := conn.Query(context.Background(), "SELECT coalesce(state, ''), coalesce(wait_event_type || ':' || wait_event, 'cpu'), coalesce(split_part(ltrim(query), ' ', 1), '') FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_xid IS NOT NULL")
		if err != nil {
			continue
		}
		samples++
		found := false
		for rows.Next() {
			var state, wait, verb string
			if err := rows.Scan(&state, &wait, &verb); err != nil {
				counts["unreadable"]++
				continue
			}
			found = true
			if state == "active" {
				counts[state+" "+strings.ToUpper(verb)+" "+wait]++
			} else {
				counts[state+" after "+strings.ToUpper(verb)]++
			}
		}
		rows.Close()
		if !found {
			none++
		}
	}
}

// runtimeHists reads the Go scheduler latency and GC pause histograms.
func runtimeHists() map[string]*metrics.Float64Histogram {
	m := []metrics.Sample{{Name: "/sched/latencies:seconds"}, {Name: "/sched/pauses/total/gc:seconds"}}
	metrics.Read(m)
	out := map[string]*metrics.Float64Histogram{}
	for _, x := range m {
		if x.Value.Kind() == metrics.KindFloat64Histogram {
			out[x.Name] = x.Value.Float64Histogram()
		}
	}
	return out
}

// diffHists summarizes each histogram's growth between two reads: count,
// p50, p99 and max (bucket upper bounds, in milliseconds) and the time
// they add up to (bucket lower bounds, a floor).
func diffHists(a, b map[string]*metrics.Float64Histogram) map[string]any {
	out := map[string]any{}
	for name, h := range b {
		prev := a[name]
		counts := make([]uint64, len(h.Counts))
		var total uint64
		for i, c := range h.Counts {
			if prev != nil && i < len(prev.Counts) {
				c -= prev.Counts[i]
			}
			counts[i] = c
			total += c
		}
		upper := func(i int) float64 { // the last bucket's upper bound is +Inf
			if math.IsInf(h.Buckets[i+1], 1) {
				return h.Buckets[i] * 1000
			}
			return h.Buckets[i+1] * 1000
		}
		q := func(f float64) float64 {
			var n uint64
			for i, c := range counts {
				n += c
				if total > 0 && float64(n) >= f*float64(total) {
					return upper(i)
				}
			}
			return 0
		}
		var floor float64
		maxMS := 0.0
		for i, c := range counts {
			if c > 0 {
				lo := h.Buckets[i]
				if lo > 0 {
					floor += lo * float64(c)
				}
				maxMS = upper(i)
			}
		}
		out[name] = map[string]any{"count": total, "p50_ms": q(0.5), "p99_ms": q(0.99), "max_bucket_ms": maxMS, "sum_floor_s": floor}
	}
	return out
}
