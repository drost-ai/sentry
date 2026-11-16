package q01bench

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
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
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/refprofile"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

// The small diagnostic profile defaults to3GiB. Larger reference/aged
// runs must declare their cap in both configuration and host manifest.
const defaultDatasetSize = 3 << 30

// TestQ01Workload runs the cases named by SENTRY_Q01_CASES (default
// ingest,expiry,mixed), writing owner-only results under the directory
// SENTRY_Q01_BENCH names. It needs the PostgreSQL catalog
// (SENTRY_TEST_CATALOG=postgresql) and is skipped otherwise. The load
// runs in a separate generator process (TestQ01Generator), so the
// platform's CPU, allocation and GC figures are its own (the gateway runs
// in the platform's process here, unlike a deployment). Load and phase
// bounds come from the environment (see config).
//
//   - ingest: sensor and HTTP evidence and detection, nothing eligible
//     for expiry;
//   - expiry: input quiet, retention expiring what ingest committed
//     (applied once all of it is past the retention period);
//   - reserve: first case on a fresh fixture; builds two retention periods
//     of input before enabling expiry, then measures backlog drain with input;
//   - mixed: input on, with retention expiring records once they are
//     60 s old (the minimum period); its warmup covers at least one
//     retention period;
//   - burst: 100 concurrent 64 KiB exchanges at once (the E03 burst).
//
// A case stops when the dataset passes its cap or the free space of the
// database, temporary or output filesystem falls under
// SENTRY_Q01_MIN_FREE_GB (default 20); a guard that cannot read its input
// stops it too. SENTRY_Q01_PROFILE=0 skips the CPU profiles and
// SENTRY_Q01_DIAG=0 the writer diagnostics and activity sampling (the
// controls for their overhead).
func TestQ01Workload(t *testing.T) {
	out := os.Getenv("SENTRY_Q01_BENCH")
	if out == "" {
		t.Skip("set SENTRY_Q01_BENCH to an output directory to run the Q-01 diagnostic workload")
	}
	if os.Getenv("SENTRY_TEST_CATALOG") != "postgresql" {
		t.Fatal("the Q-01 workload runs on the PostgreSQL catalog (SENTRY_TEST_CATALOG=postgresql)")
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cases := strings.Split(envOr("SENTRY_Q01_CASES", "ingest,expiry,mixed"), ",")
	minFreeGB, err := strconv.Atoi(envOr("SENTRY_Q01_MIN_FREE_GB", "20"))
	if err != nil || minFreeGB < 1 {
		t.Fatalf("SENTRY_Q01_MIN_FREE_GB must be a positive number of GiB")
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	b := newBench(t, out, cfg)
	retentionPeriod := time.Duration(cfg.RetentionSeconds) * time.Second
	b.minFree = int64(minFreeGB) << 30
	t.Cleanup(func() { b.stopLoad(cfg.Phases.Drain) })
	for _, c := range cases {
		switch c {
		case "ingest":
			b.run(caseSpec{Name: "ingest", Load: true, Warmup: cfg.Phases.Warmup})
		case "expiry":
			// Everything committed so far is eligible once the input has
			// been quiet for the retention period, so the case measures
			// retention draining a backlog it can see whole.
			b.stopLoad(cfg.Phases.Drain)
			if !b.retained {
				if g := b.sleepGuarded(retentionPeriod); g != "" {
					t.Fatalf("guard before case expiry: %s", g)
				}
			}
			b.applyRetention()
			b.run(caseSpec{Name: "expiry", Expiring: true})
		case "reserve":
			if b.retained {
				t.Fatal("reserve must start before retention is enabled; use a fresh fixture")
			}
			// A full retention period of already-eligible backlog is available
			// at T0, so expiry can demonstrate headroom above continuing input.
			b.run(caseSpec{Name: "reserve", Load: true, Expiring: true, SeedBacklog: true, Warmup: max(cfg.Phases.Warmup, 2*retentionPeriod)})
		case "mature-reserve":
			if len(cases) != 1 || !cfg.GroupRetention || !matureProfileMatches(cfg) || (cfg.CustodyRuntime != platform.GroupedCustodyV1 && cfg.CustodyRuntime != platform.GroupedCustodyV2 && cfg.CustodyRuntime != platform.GroupedCustodyV3 && cfg.CustodyRuntime != platform.SealedCustodyV1) || cfg.OperatorProfile != "reference-v1" || !cfg.Metadata || !cfg.StreamAccounting || !cfg.BucketAudit || cfg.ArchiveMode != "local" || cfg.Phases.Warmup < 600*time.Second || cfg.Phases.Measure < 180*time.Second || cfg.Load.SensorPerSecond != 765 || cfg.Load.HTTPPerSecond != 100 || cfg.Load.HTTPBytes != 4096 || cfg.Load.HTTPMode != modeExchange {
				t.Fatal("mature-reserve requires the explicit fresh or one-hour-reserve profile; aged protection is prepared before real warmup")
			}
			b.applyRetention()
			b.run(caseSpec{Name: "mature-reserve", Load: true, Expiring: true, MatureSeed: true, Warmup: max(cfg.Phases.Warmup, 600*time.Second)})
		case "mixed":
			b.applyRetention()
			b.run(caseSpec{Name: "mixed", Load: true, Expiring: true, Warmup: mixedWarmup(cfg)})
		case "burst":
			b.stopLoad(cfg.Phases.Drain)
			b.run(caseSpec{Name: "burst", Burst: 100})
		default:
			t.Fatalf("unknown case %q", c)
		}
	}
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

type caseSpec struct {
	Name        string        `json:"name"`
	Load        bool          `json:"load"`
	Expiring    bool          `json:"retention_on"`
	Burst       int           `json:"burst,omitempty"`
	Warmup      time.Duration `json:"warmup"`
	SeedBacklog bool          `json:"seed_backlog,omitempty"`
	MatureSeed  bool          `json:"mature_seed,omitempty"`
}

type bench struct {
	t               *testing.T
	out             string
	env             *testenv.Env
	cfg             config
	gcfg            genConfig
	custodian       *apiclient.Client
	activeOperator  *operatorRun
	rawStages       *rawStageRecorder
	retirementSpans *retirementSpans
	schema          string
	acks            *ackObserver
	retained        bool
	profile         bool
	diag            bool
	minFree         int64 // bytes

	loadMu    sync.Mutex
	proc      *exec.Cmd
	stdin     io.WriteCloser
	read      sync.WaitGroup
	statMu    sync.Mutex
	stat      genStats
	burstDone chan struct{}
	ledgers   []string

	// The journal read back so far (post phase, or explicitly streaming): every record event
	// and each completion by kind. httpEv is each request's evidence by
	// the request ID and stage its record events carry (made on the first
	// read: a bench built by hand has none); httpByReq caches the requests
	// whose final record has been read. reqFields counts the record events
	// that carry a request ID, reqFieldBytes what those fields add to the
	// journal.
	scanned               uint64
	records               []completion
	sensor                []completion
	recordLog             completionLog
	seen                  seenCounts
	escalated             []completion
	obsByID               map[string]completion
	seenID                map[string]int
	httpByReq             map[string]completion
	httpEv                map[string]*httpEvidence
	reqFields             int
	reqFieldBytes         int
	accountingCalls       uint64
	accountingTime        time.Duration
	accountingHistory     string
	accountingBound       bool
	accountingDrainCutoff bool

	// crash is the catalog-crash-v1 fault of the measured window, if any.
	crash *catalogCrash
}

// benchmarkWriterLanes is optionally set by -ldflags -X when producing the
// two artifacts for a guarded run. Only this test binary consumes it; shipped
// platform defaults are unchanged. The effective mode is recorded in snapshots.
var benchmarkWriterLanes string
var benchmarkIngestPriority string
var benchmarkArchiveMaxRecords string
var benchmarkArchivePlacements string
var benchmarkInlineCommit string
var benchmarkGroupKeyRouting string
var benchmarkJournalRangeRouting string
var benchmarkArchiveGroupSummaries string
var benchmarkScopedNativeReads string

// benchmarkGroupedHTTP is set by -ldflags -X to run the reference workload
// with HTTP exchanges in evidence groups (the default-off E11 layout). It is
// valid only under the sealed custody runtime, where that layout exists.
var benchmarkGroupedHTTP string

func archivePublicationBound(value string, grouped bool) (int, error) {
	if value == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 || n > 4096 || !grouped {
		return 0, fmt.Errorf("benchmark archive record bound requires grouped retention and1..4096 records")
	}
	return n, nil
}

func newBench(t *testing.T, out string, cfg config) *bench {
	if cfg.RetentionSeconds == 0 {
		cfg.RetentionSeconds = 60
	}
	if cfg.GroupBucketSeconds == 0 {
		cfg.GroupBucketSeconds = 10
	}
	if cfg.GroupSlots == 0 {
		cfg.GroupSlots = 256
	}
	if lag := crashOfferLag(cfg); lag > 0 {
		saved := offerLagAllowance
		offerLagAllowance = lag
		t.Cleanup(func() { offerLagAllowance = saved })
	}
	diag := os.Getenv("SENTRY_Q01_DIAG") != "0"
	writerdiag.Enable(diag)
	t.Cleanup(func() { writerdiag.Enable(false) })
	acks := &ackObserver{}
	opts := testenv.Options{PreserveState: os.Getenv("SENTRY_PGTEST_PRESERVE") == "1", SharedPayloads: cfg.SharedPayloads, Archive: cfg.ArchiveMode, PlatformTransport: ackTransport{base: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 8, IdleConnTimeout: 90 * time.Second, ResponseHeaderTimeout: 60 * time.Second}, observer: acks}}
	if cfg.DeliveryTrace {
		opts.Diagnostics = &gateway.Diagnostics{DeliveryTrace: true}
	}
	opts.ArchiveTune = func(a *platform.ArchiveConfig) { a.ExperimentalIndexedWork = cfg.IndexedArchiveWork }
	if benchmarkArchivePlacements != "" && benchmarkArchivePlacements != "0" && benchmarkArchivePlacements != "1" {
		t.Fatal("archive placements must be0or1")
	}
	if benchmarkInlineCommit != "" && benchmarkInlineCommit != "0" && benchmarkInlineCommit != "1" {
		t.Fatal("inline composition must be0or1")
	}
	if benchmarkGroupKeyRouting != "" && benchmarkGroupKeyRouting != "0" && benchmarkGroupKeyRouting != "1" {
		t.Fatal("benchmarkGroupKeyRouting must be0or1")
	}
	if benchmarkScopedNativeReads != "" && benchmarkScopedNativeReads != "0" && benchmarkScopedNativeReads != "1" {
		t.Fatal("benchmarkScopedNativeReads must be0or1")
	}
	if benchmarkJournalRangeRouting != "" && benchmarkJournalRangeRouting != "0" && benchmarkJournalRangeRouting != "1" {
		t.Fatal("benchmarkJournalRangeRouting must be0or1")
	}
	if benchmarkJournalRangeRouting == "1" && benchmarkGroupKeyRouting != "1" {
		t.Fatal("journal ranges require grouped key routing")
	}
	if benchmarkArchiveGroupSummaries != "" && benchmarkArchiveGroupSummaries != "0" && benchmarkArchiveGroupSummaries != "1" {
		t.Fatal("benchmarkArchiveGroupSummaries must be0or1")
	}
	var spanRecorder *retirementSpans
	if os.Getenv("SENTRY_Q01_CASES") == "mature-reserve" {
		spanRecorder = &retirementSpans{}
		t.Cleanup(func() {
			if err := spanRecorder.err(); err != nil {
				t.Errorf("retirement span evidence: %v", err)
			}
		})
		opts.StoreFaults = &store.Faults{AfterEvidenceGroupPhysical: spanRecorder.physicalCommit}
	}
	opts.CustodyRuntime = cfg.CustodyRuntime
	opts.ScopedNativeReads = benchmarkScopedNativeReads == "1"
	if benchmarkGroupedHTTP != "" && benchmarkGroupedHTTP != "0" && benchmarkGroupedHTTP != "1" {
		t.Fatal("grouped HTTP benchmark setting must be 0 or 1")
	}
	if cfg.IncidentProtectionSeconds != 0 {
		if !cfg.GroupRetention {
			t.Fatal("SENTRY_Q01_INCIDENT_PROTECTION_SECONDS applies only with group retention")
		}
		opts.IncidentProtectionSeconds = int64(cfg.IncidentProtectionSeconds)
	}
	if benchmarkGroupedHTTP == "1" {
		if cfg.CustodyRuntime != platform.SealedCustodyV1 {
			t.Fatal("grouped HTTP exists only under the sealed custody runtime")
		}
		opts.GroupedHTTP = true
	}
	var rawStages *rawStageRecorder
	if cfg.OperatorProfile != "" {
		f, err := os.OpenFile(filepath.Join(out, "raw-read-stages.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		rawStages = &rawStageRecorder{file: f}
		t.Cleanup(func() {
			if err := rawStages.close(); err != nil {
				t.Errorf("raw-read stage trace: %v", err)
			}
		})
	}
	if benchmarkArchivePlacements == "1" || benchmarkInlineCommit == "1" || benchmarkGroupKeyRouting == "1" || benchmarkArchiveGroupSummaries == "1" || rawStages != nil || spanRecorder != nil {
		opts.SetupPlatform = func(p *platform.Platform) {
			if spanRecorder != nil {
				p.Retention.SetExpiryObserver(spanRecorder.logicalCommit)
			}
			if cfg.CustodyRuntime == "" && benchmarkArchiveGroupSummaries == "1" {
				if p.Archive == nil {
					t.Fatal("archive summaries require archive")
				}
				p.Archive.Archiver.EnableGroupSummariesExperiment()
			}
			if rawStages != nil {
				p.API.SetRawReadObserver(rawStages.record)
			}
			if cfg.CustodyRuntime == "" && benchmarkGroupKeyRouting == "1" {
				if err := p.Store.EnableGroupKeyRoutingWithOptions(store.GroupKeyRoutingOptions{DisableJournalRanges: benchmarkJournalRangeRouting == "0"}); err != nil {
					t.Fatal(err)
				}
			}

			if cfg.CustodyRuntime == "" && benchmarkArchivePlacements == "1" {
				if p.Archive == nil {
					t.Fatal("archive placements require archive")
				}
				p.Archive.Archiver.EnablePlacementHintsExperiment()
			}
			if cfg.CustodyRuntime == "" && benchmarkInlineCommit == "1" {
				p.Ingest.EnableInlineCommitExperiment()
			}
		}
	}
	archiveBound, err := archivePublicationBound(benchmarkArchiveMaxRecords, cfg.GroupRetention)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GroupRetention {
		opts.GroupRetention = runGroupRetention(cfg, archiveBound)
	}
	if cfg.Metadata {
		metadata := retention.MetadataConfig(refprofile.Metadata())
		opts.Metadata = &metadata
	}
	if cfg.ReferenceProfile != "" {
		if err := referenceSwitchesUnset(); err != nil {
			t.Fatal(err)
		}
		ref, tune := refprofile.Reference(), opts.ArchiveTune
		opts.ArchiveTune = func(a *platform.ArchiveConfig) {
			tune(a)
			a.SegmentMaxAgeSeconds, a.OverdueAfterSeconds, a.EvictLocalAfterSeconds = ref.Archive.SegmentMaxAgeSeconds, ref.Archive.OverdueAfterSeconds, ref.Archive.EvictLocalAfterSeconds
		}
	}
	if benchmarkWriterLanes != "" {
		n, err := strconv.Atoi(benchmarkWriterLanes)
		if err != nil || (n != 1 && n != 3) {
			t.Fatal("benchmark writer lanes must be 1 or 3")
		}
		opts.WriterLanes = n
	}
	if benchmarkIngestPriority != "" {
		if benchmarkIngestPriority != "0" && benchmarkIngestPriority != "1" {
			t.Fatal("benchmark ingest priority must be0or1")
		}
		opts.IngestPriority = benchmarkIngestPriority == "1"
	}
	env := testenv.Start(t, opts)
	for name, sink := range map[string]*testenv.SyncBuffer{"platform-live.jsonl": env.PlatformLogs, "gateway-live.jsonl": env.GatewayLogs} {
		file, err := os.OpenFile(filepath.Join(out, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		sink.SetMirror(file)
		t.Cleanup(func() {
			sink.SetMirror(nil)
			if err := file.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	b := &bench{retirementSpans: spanRecorder, rawStages: rawStages, t: t, out: out, env: env, cfg: cfg, acks: acks, profile: os.Getenv("SENTRY_Q01_PROFILE") != "0", diag: diag,
		schema:  "sentry_" + strings.ReplaceAll(testenv.Installation, "-", "_"),
		gcfg:    genConfig{PlatformURL: env.PlatformURL(), GatewayURL: env.GatewayURL(), Installation: env.Store().Installation(), Target: testenv.Target, History: cfg.Metadata, MaxOfferLagNS: int64(crashOfferLag(cfg))},
		obsByID: map[string]completion{}, seenID: map[string]int{}, httpByReq: map[string]completion{}}
	b.enableSQLProfile()
	t.Cleanup(func() {
		if t.Failed() {
			write(t, filepath.Join(out, "failed-native-custody.json"), b.nativeAbortSnapshot())
			write(t, filepath.Join(out, "failed-generator-stats.json"), b.stats())
		}
	})
	ctx := context.Background()
	admin := env.AdminClient()
	for i := 0; i < producers; i++ {
		name := producerName(i)
		outbox, err := prepareGeneratorOutbox(out, env.Store().Installation(), testenv.Target, i)
		if err != nil {
			t.Fatal(err)
		}
		b.gcfg.Outboxes = append(b.gcfg.Outboxes, outbox)
		req := contract.SensorSourceRequest{Target: testenv.Target, Producer: name, Cluster: cluster, NodeUID: nodeUID(i), NodeName: name,
			Kinds: []string{contract.SensorProcessExec, contract.SensorProcessExit, contract.SensorSocket, contract.SensorLogFragment, contract.SensorGap, contract.SensorHeartbeat}}
		if err := admin.Do(ctx, "POST", "/v1/admin/sensor-sources", req, nil); err != nil {
			t.Fatalf("source %s: %v", name, err)
		}
		var issued contract.IssuedCredential
		if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: name, Role: contract.RoleSensor, Target: testenv.Target, Producer: name}, &issued); err != nil {
			t.Fatalf("credential %s: %v", name, err)
		}
		if err := apiclient.New(env.PlatformURL(), issued.Token, nil).Do(ctx, "POST", "/v1/sensor-producer/epochs", contract.ProducerEpochRequest{Epoch: outbox.Epoch}, nil); err != nil {
			t.Fatalf("epoch %s: %v", name, err)
		}
		b.gcfg.Tokens = append(b.gcfg.Tokens, issued.Token)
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
	g := &gen{cfg: b.gcfg}
	for _, r := range g.batch(0, 4, time.Now(), true, true) {
		if err := r.Validate(); err != nil {
			t.Fatalf("generated %s record: %v", r.Kind, err)
		}
	}
	return b
}

// applyRetention applies the minimum retention period to the target.
func (b *bench) applyRetention() {
	if b.retained {
		return
	}
	if err := b.transitionRetention(true); err != nil {
		b.t.Fatal(err)
	}
}

// transitionRetention uses a fresh public plan/apply/readback even when a policy
// already exists. A mature reserve run must actually disable and resume it;
// toggling only fixture bookkeeping would fabricate the seeded workload.
func (b *bench) transitionRetention(enabled bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var scope contract.RetentionScope
	if err := b.custodian.Do(ctx, "GET", "/v1/retention/scope?target="+url.QueryEscape(testenv.Target), nil, &scope); err != nil {
		return err
	}
	if scope.Installation != testenv.Installation || scope.CatalogID != b.env.Store().CatalogID() {
		return fmt.Errorf("retention scope belongs to another fixture")
	}
	spec := contract.RetentionPolicySpec{Format: contract.FormatRetentionPolicy, Target: testenv.Target, Enabled: enabled,
		RawSeconds: b.cfg.RetentionSeconds, DerivedSeconds: b.cfg.RetentionSeconds,
		Scope: scope}
	var plan contract.RetentionPlan
	if err := b.custodian.Do(ctx, "POST", "/v1/retention/plans", contract.RetentionPlanRequest{Policy: spec}, &plan); err != nil {
		return err
	}
	if err := b.custodian.Do(ctx, "PUT", "/v1/retention/policies/"+testenv.Target, contract.ApplyRetentionRequest{PlanID: plan.PlanID, Reason: "Q-01 diagnostic workload"}, nil); err != nil {
		return err
	}
	var current contract.RetentionPolicy
	if err := b.custodian.Do(ctx, "GET", "/v1/retention/policies/"+testenv.Target, nil, &current); err != nil {
		return err
	}
	if current.Enabled != enabled || current.RawSeconds != b.cfg.RetentionSeconds || current.DerivedSeconds != b.cfg.RetentionSeconds || current.Scope.Installation != scope.Installation || current.Scope.CatalogID != scope.CatalogID {
		return fmt.Errorf("public retention transition readback differs from the intended policy")
	}
	b.retained = enabled
	return nil
}

// startLoad starts a generator process (this test binary running
// TestQ01Generator) writing its ledger in dir; its configuration, tokens
// included, goes in its environment.
func (b *bench) startLoad(dir string, cs caseSpec) {
	b.startLoadWithLoad(dir, cs, nil)
}

func (b *bench) startLoadWithLoad(dir string, cs caseSpec, override *load) {
	b.loadMu.Lock()
	defer b.loadMu.Unlock()
	if b.proc != nil {
		return
	}
	c := b.gcfg
	c.DrainSeconds = int(b.cfg.Phases.Drain / time.Second)
	c.Load = b.cfg.Load
	if override != nil {
		if b.cfg.FaultProfile != "finite-overload-v1" || cs.Burst != 0 {
			b.t.Fatal("load override requires finite-overload-v1")
		}
		c.Load = *override
		c.OfferSpanNS = int64(30 * time.Second)
	}
	c.Ledger = filepath.Join(dir, fmt.Sprintf("ledger-%d.jsonl", len(b.ledgers)+1))
	if b.cfg.FaultProfile == "producer-stall-v1" {
		c.DeliveryPauseFiles = []string{filepath.Join(dir, "producer-0.delivery-paused"), ""}
	}

	if cs.Burst > 0 {
		c.Burst, c.Load = cs.Burst, load{HTTPBytes: 64 << 10, HTTPMode: modeExchange}
	}
	b.ledgers = append(b.ledgers, c.Ledger)
	raw, _ := json.Marshal(c)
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
	b.burstDone = make(chan struct{})
	burstDone := b.burstDone
	b.statMu.Unlock()
	b.read.Add(1)
	go func() {
		defer b.read.Done()
		sc := bufio.NewScanner(stdout)
		signalled := false
		for sc.Scan() {
			var st genStats
			if json.Unmarshal(sc.Bytes(), &st) == nil {
				b.statMu.Lock()
				b.stat = st
				b.statMu.Unlock()
				if st.BurstDone && !signalled {
					signalled = true
					close(burstDone)
				}
			}
		}
	}()
}

// stopLoad stops the generator: it stops offering, delivers what it
// queued and exits. It is given bound to do so, then killed (reported).
func (b *bench) stopLoad(bound time.Duration) error {
	b.loadMu.Lock()
	defer b.loadMu.Unlock()
	if b.proc == nil {
		return nil
	}
	b.stdin.Close()
	exited := make(chan error, 1)
	go func() {
		b.read.Wait()
		exited <- b.proc.Wait()
	}()
	var err error
	select {
	case err = <-exited:
	case <-time.After(bound):
		b.proc.Process.Kill()
		<-exited
		err = fmt.Errorf("the generator did not stop within %s and was killed", bound)
	}
	b.proc = nil
	// A later generator continues each producer's sequence.
	if seq := b.stats().Seq; len(seq) == producers {
		b.gcfg.Start = seq
	}
	if terminal := b.stats().Terminal; len(terminal) == producers {
		b.gcfg.TerminalStart = terminal
	}
	return err
}

func (b *bench) stats() genStats {
	b.statMu.Lock()
	defer b.statMu.Unlock()
	return b.stat
}

// guard checks the dataset's size and the free space of every
// filesystem the run writes to: the output, the database (its WAL is in
// its data directory) and temporary files. A check that cannot read its
// input is itself a stop.
func (b *bench) guard() string {
	if err := b.env.PlatformLogs.MirrorError(); err != nil {
		return "platform log capture: " + err.Error()
	}
	if err := b.env.GatewayLogs.MirrorError(); err != nil {
		return "gateway log capture: " + err.Error()
	}
	if b.retirementSpans != nil {
		if err := b.retirementSpans.err(); err != nil {
			return "retirement span evidence: " + err.Error()
		}
	}
	if b.rawStages != nil {
		if err := b.rawStages.err(); err != nil {
			return "raw-read stage tracing: " + err.Error()
		}
	}
	if b.activeOperator != nil {
		if err := b.activeOperator.err(); err != nil {
			return "operator workload: " + err.Error()
		}
	}
	if message := b.stats().Fatal; message != "" {
		return "generator failed: " + message
	}
	if b.stats().HistoryBroken {
		return "producer history contradicted acknowledged evidence"
	}
	size, err := b.dbSize()
	if err != nil && b.crash.tolerates(time.Now()) {
		// The catalog is down by design: the dataset bound is checked again
		// once it is back; the host's free space is still checked below.
		b.crash.noteError(err)
		return b.freeSpaceGuard()
	}
	if err != nil {
		return "cannot read the database size: " + err.Error()
	}
	if b.cfg.SharedPayloads {
		shared, e := b.env.Store().SharedPayloadStatus()
		if e != nil {
			return "cannot read shared payload storage: " + e.Error()
		}
		if shared.CipherBytesUnlinked > shared.CipherBytesPublished || shared.CipherBytesPublished-shared.CipherBytesUnlinked > uint64(1<<63-1) {
			return "shared payload byte counters are inconsistent"
		}
		extra := int64(shared.CipherBytesPublished - shared.CipherBytesUnlinked)
		if size > int64(1<<63-1)-extra {
			return "primary storage byte count overflow"
		}
		size += extra
	}
	limit := int64(b.cfg.DatasetGiB) << 30
	if b.cfg.DatasetGiB == 0 {
		limit = defaultDatasetSize
	} // hand-built test fixture
	if size > limit {
		return fmt.Sprintf("dataset %d bytes past %d", size, limit)
	}
	return b.freeSpaceGuard()
}

// freeSpaceGuard checks the free space of every filesystem the run writes.
func (b *bench) freeSpaceGuard() string {
	seen := map[uint64]bool{}
	for _, dir := range []string{b.out, b.env.PGServer.Dir, os.TempDir()} {
		var st syscall.Stat_t
		var fs syscall.Statfs_t
		if err := syscall.Stat(dir, &st); err != nil {
			return fmt.Sprintf("cannot read the filesystem of %s: %v", dir, err)
		}
		if err := syscall.Statfs(dir, &fs); err != nil {
			return fmt.Sprintf("cannot read the free space of %s: %v", dir, err)
		}
		if seen[uint64(st.Dev)] {
			continue
		}
		seen[uint64(st.Dev)] = true
		if free := int64(fs.Bavail) * int64(fs.Bsize); free < b.minFree {
			return fmt.Sprintf("free space of %s %d bytes under %d", dir, free, b.minFree)
		}
	}
	return ""
}

// sleepGuarded waits d, checking the guard every five seconds.
func (b *bench) sleepGuarded(d time.Duration) string {
	return b.sleepGuardedObserved(d, nil)
}
func (b *bench) sleepGuardedObserved(d time.Duration, observe func() error) string {
	end := time.Now().Add(d)
	var nextGuard time.Time
	for time.Now().Before(end) {
		if !time.Now().Before(nextGuard) {
			if g := b.guard(); g != "" {
				return g
			}
			nextGuard = time.Now().Add(5 * time.Second)
		}
		if err := b.streamAccounting(); err != nil {
			return "streaming accounting: " + err.Error()
		}
		if observe != nil {
			if err := observe(); err != nil {
				return "warmup observation: " + err.Error()
			}
		}
		wait := b.accountingInterval()
		if observe != nil && b.cfg.Timeline > 0 {
			wait = min(wait, b.cfg.Timeline)
		}
		time.Sleep(min(wait, time.Until(end)))
	}
	return ""
}

// snapshot is the state at one instant of the case: the cheap,
// in-process counters first (read together), then retention's small
// state and PostgreSQL's counters.
type snapshot struct {
	GroupRouting       store.GroupKeyRoutingStats           `json:"group_key_routing"`
	At                 time.Time                            `json:"at"`
	JournalSeq         uint64                               `json:"journal_sequence"`
	Commits            uint64                               `json:"commits"`
	Reads              uint64                               `json:"backend_reads"`
	Writes             uint64                               `json:"backend_writes"`
	WriterLanes        catalog.WriterStats                  `json:"writer_lanes"`
	WriterTime         time.Duration                        `json:"writer_time"`
	MetadataScheduling retention.MetadataScheduling         `json:"metadata_scheduling"`
	Metadata           retention.MetadataStats              `json:"metadata"`
	MetadataError      string                               `json:"metadata_error,omitempty"`
	Retention          retention.Stats                      `json:"retention"`
	Deferred           map[string]int                       `json:"deferred"`
	Blocked            int                                  `json:"blocked_intents"`
	Ret                retentionSnap                        `json:"retention_state"`
	Mem                runtime.MemStats                     `json:"-"`
	Hists              map[string]*metrics.Float64Histogram `json:"-"`
	PG                 map[string]any                       `json:"postgresql"`
	ProcIO             map[string]uint64                    `json:"postgresql_process_io,omitempty"`
	TakenIn            time.Duration                        `json:"taken_in"`
	GeneratorSeq       []uint64                             `json:"generator_sequences"`
	GroupLifecycle     map[string]uint64                    `json:"group_lifecycle,omitempty"`
}

func (b *bench) snapshot() snapshot {
	st := b.env.Store()
	s := snapshot{At: time.Now()}
	s.GroupRouting = st.GroupKeyRoutingStatistics()
	s.JournalSeq = st.JournalHead()
	s.Commits, s.Reads, s.Writes, s.WriterTime = st.Commits(), st.BackendReads(), st.BackendWrites(), st.WriterTime()
	s.WriterLanes, _ = st.WriterLaneStats()
	s.Retention = b.env.Platform.Retention.Stats()
	if b.cfg.Metadata {
		var err error
		s.Metadata, err = b.env.Platform.Metadata.Stats()
		s.MetadataScheduling = b.env.Platform.Metadata.Scheduling()
		if err != nil {
			s.MetadataError = err.Error()
		}
	}
	runtime.ReadMemStats(&s.Mem)
	s.Hists = runtimeHists()
	s.GeneratorSeq = b.stats().Seq
	var retentionErr error
	s.Deferred, s.Ret.Frontier, retentionErr = b.retentionState()
	if retentionErr != nil {
		b.t.Fatalf("retention measurement state: %v", retentionErr)
	}
	if b.retained {
		var pol contract.RetentionPolicy
		if err := b.custodian.Do(context.Background(), "GET", "/v1/retention/policies/"+testenv.Target, nil, &pol); err != nil {
			b.t.Fatalf("retention measurement policy: %v", err)
		}
		s.Blocked = pol.Status.Blocked
	}
	s.setRetentionCounts()
	if b.cfg.GroupRetention {
		s.GroupLifecycle = b.groupLifecycle()
	}
	s.PG = b.pgCounters()
	s.ProcIO = b.procIO()
	s.TakenIn = time.Since(s.At)
	return s
}

// Census of the fixture's group summaries in one read snapshot. The fixture
// has exactly one protected consumer (detector). No ordinary members or raw
// envelopes are read. These are diagnostic blockers under the configured
// minimum periods, not authorization for deletion or a policy-impact answer.
func (b *bench) groupLifecycle() map[string]uint64 {
	out := map[string]uint64{}
	c := b.env.Store().GroupRetention()
	err := b.env.Store().View(func(tx *store.Tx) error {
		floor := tx.Checkpoint("detector")
		now := b.env.Store().Now()
		return tx.ForEach("evidence_groups", "", "", func(_ string, raw []byte) error {
			var g store.EvidenceGroup
			if err := json.Unmarshal(raw, &g); err != nil {
				return err
			}
			out["groups"]++
			out["members"] += g.Count
			if g.Kind == store.GroupKindHTTP {
				out["http_groups"]++
				out["http_members"] += g.Count
			}
			pending := g.PendingCustody
			if g.SealedCustody() {
				var err error
				pending, err = tx.NativeGroupPending(&g)
				if err != nil {
					return err
				}
			}
			out["pending_custody_members"] += pending
			state := "raw_ready"
			switch {
			case g.RawRetiredAt != nil:
				state = "raw_retired"
			case g.SealedAt == nil:
				state = "membership_open"
			case now.Before(g.SealedAt.Add(time.Duration(c.RawSeconds) * time.Second)):
				state = "raw_period"
			case pending > 0:
				state = "raw_pending_custody"
			case floor < g.JournalThrough:
				state = "raw_consumer"
			}
			out[state+"_groups"]++
			out[state+"_members"] += g.Count
			if g.RawRetiredAt != nil && !g.RawCollected {
				out["raw_physical_pending_groups"]++
			}
			if g.DerivedRetiredAt != nil {
				out["derived_retired_members"] += g.Count
				if !g.DerivedCollected {
					out["derived_physical_pending_groups"]++
				}
			}
			return nil
		})
	})
	if err != nil {
		b.t.Fatalf("group lifecycle census: %v", err)
	}
	return out
}

// Only intentional raw holds/claims are excluded. Operational blockers,
// including archive and protected-consumer lag, still count as capacity backlog.
// Blocked intents can name derived work or whole archive resources, so their
// count is not a count of protected raw records.
func (s *snapshot) setRetentionCounts() {
	s.Ret.RawExpired, s.Ret.DerivedExpired = s.Retention.RawExpired, s.Retention.DerivedExpired
	s.Ret.Excluded = s.Deferred[retention.KindRaw+"/held"] + s.Deferred[retention.KindRaw+"/preserved"]
}

// retentionState reads retention's deferred records by phase and reason,
// and the oldest observed time any raw frontier has not passed. The
// bucket names are internal/retention's.
func (b *bench) retentionState() (map[string]int, time.Time, error) {
	deferred := map[string]int{}
	var frontier time.Time
	err := b.env.Store().View(func(tx *store.Tx) error {
		if err := tx.ForEach("retention_deferred", testenv.Target+"\x00", "", func(k string, v []byte) error {
			parts := strings.Split(k, "\x00")
			if len(parts) >= 2 {
				deferred[parts[1]+"/"+string(v)]++
			}
			return nil
		}); err != nil {
			return err
		}
		return tx.ForEach("retention_frontier", testenv.Target+"\x00"+retention.KindRaw, "", func(_ string, v []byte) error {
			if t, ok := indexKeyTime(string(v)); ok && (frontier.IsZero() || t.Before(frontier)) {
				frontier = t
			}
			return nil
		})
	})
	return deferred, frontier, err
}

// indexKeyTime reads the observed time an index key (target \x00
// TimeKey \x00 evidence ID) carries.
func indexKeyTime(key string) (time.Time, bool) {
	for _, part := range strings.Split(key, "\x00") {
		if len(part) == 16 {
			if n, err := strconv.ParseUint(part, 16, 64); err == nil {
				return time.Unix(0, int64(n)), true
			}
		}
	}
	return time.Time{}, false
}

// run runs one case through its phases.
func (b *bench) run(cs caseSpec) {
	t := b.t
	dir := filepath.Join(b.out, cs.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ph := map[string]time.Time{"setup": time.Now()}
	res := map[string]any{"case": cs, "config": b.cfg, "diagnostics": b.diag, "profiled": b.profile, "catalog": b.env.Store().Catalog()}
	res["inline_commit_experiment"] = b.cfg.CustodyRuntime != "" || benchmarkInlineCommit == "1"
	res["inline_commit_linker_requested"] = benchmarkInlineCommit == "1"
	res["scoped_native_reads_experiment"] = benchmarkScopedNativeReads == "1"
	res["grouped_http_requested"] = benchmarkGroupedHTTP == "1"
	groupedAtStart := b.env.Store().GroupedHTTPAdmission()
	res["group_key_routing_enabled"] = b.env.Store().GroupKeyRoutingEnabled()
	res["journal_range_routing_enabled"] = b.env.Store().JournalRangeRoutingEnabled()
	res["archive_group_summaries_enabled"] = b.env.Platform.Archive != nil && b.env.Platform.Archive.Archiver.GroupSummariesEnabled()
	res["multi_group_prefetch_enabled"] = b.env.Store().MultiGroupPrefetchEnabled()
	if a := b.env.Platform.Archive; a != nil {
		res["archive_native_frames_initial"] = a.Archiver.NativeFramePublicationInfo()
	}
	var operator *operatorRun
	var reserveStart matureDebt
	var finishPremeasurement func() map[string]any
	// partialStart is set once the measured window has begun, so a guard
	// stop can still export the accounting observed up to the stop.
	var partialStart *window
	abort := func(guard string) {
		if finishPremeasurement != nil {
			res["warmup_writer_samples"] = finishPremeasurement()
		}
		if sqlEnabledForAbort, err := sqlProfileRequested(); err == nil && sqlEnabledForAbort {
			res["failed_phase_postgresql_snapshot"] = b.sqlSnapshot()
		}
		if operator != nil {
			operator.close()
			res["operator"] = operator.result()
		}
		b.stopLoad(b.cfg.Phases.Drain)
		res["producer_history"] = b.stats()
		if partialStart != nil {
			// A failed case keeps its failure. This is what the observers saw
			// from the start of measurement to the stop: no acceptance credit,
			// and offers still in flight at the stop appear as missing.
			partial := map[string]any{"status": "PARTIAL_FAILED_CASE_NO_ACCEPTANCE_CREDIT", "guard": guard, "window_start": partialStart.Start}
			w := *partialStart
			w.End = time.Now()
			if err := b.streamAccounting(); err != nil {
				partial["journal_read_error"] = err.Error()
			}
			w.EndSeq, w.DrainSeq = b.scanned, b.scanned
			partial["window_end"], partial["journal_start"], partial["journal_scanned_through"] = w.End, w.StartSeq, b.scanned
			if offers, _, err := b.readLedgersForWindow(&w); err != nil {
				partial["ledger_error"] = err.Error()
			} else {
				partial["durable_acknowledgment"] = b.acknowledgmentStats(offers, w)
			}
			if d := b.env.Platform.Detector; d != nil {
				refused, last := d.ProtectionRefusals()
				partial["protection_capacity_refusals_since_start"], partial["protection_capacity_last_refusal"] = refused, last
			}
			res["partial_accounting"] = partial
		}
		write(t, filepath.Join(dir, "native-custody-at-abort.json"), b.nativeAbortSnapshot())
		res["guard"], res["phase_starts"] = guard, ph
		if a := b.env.Platform.Archive; a != nil {
			res["archive_native_frames_final"] = a.Archiver.NativeFramePublicationInfo()
		}
		write(t, filepath.Join(dir, "summary.json"), res)
		t.Fatalf("guard stopped case %s: %s", cs.Name, guard)
	}
	if cs.Load {
		b.startLoad(dir, cs)
	}

	sqlEnabled, sqlErr := sqlProfileRequested()
	if sqlErr != nil {
		t.Fatal(sqlErr)
	}
	var warmSQL statementSnapshot
	if sqlEnabled {
		warmSQL = b.sqlSnapshot()
	}
	warmStop := make(chan struct{})
	warmResult := make(chan map[string]any, 1)
	go func() {
		if !b.diag || cs.Warmup <= 0 {
			warmResult <- nil
			return
		}
		warmBound := warmWriterSampleLimit(b.cfg)
		warmResult <- b.sampleWriterWindow(warmStop, warmBound)
	}()
	stopWarm := sync.OnceValue(func() map[string]any { close(warmStop); return <-warmResult })
	finishPremeasurement = stopWarm
	defer stopWarm()
	var warmMaintenance []maintenancePoint
	var nextWarm time.Time
	if earlyOperatorCohort(b.cfg) && b.cfg.OperatorProfile != "" {
		if !cs.Load || cs.Burst > 0 {
			abort("early aged operator cohort requires steady full input")
		}
		ph["aged_cohort_collection"] = time.Now()
		// Capture enough public evidence and the first scheduled escalation.
		// This is explicit real load, with the ordinary guards/accounting.
		if guard := b.sleepGuardedObserved(10*time.Second, nil); guard != "" {
			abort("early aged cohort: " + guard)
		}
		ph["aged_cohort_prepare"] = time.Now()
		var err error
		operator, err = b.prepareOperators(dir, operatorBeforeAgedWarmup)
		if err != nil {
			abort("early aged operator setup: " + err.Error())
		}
		defer operator.close()
		res["operator_cohort_phase"] = operatorBeforeAgedWarmup
		res["operator_cohort_prepared_at"] = operator.preparedAt
	}
	ph["warmup"] = time.Now()
	warmGuard := b.sleepGuardedObserved(cs.Warmup, func() error {
		if b.cfg.Timeline <= 0 || time.Now().Before(nextWarm) {
			return nil
		}
		point, err := b.maintenancePoint()
		if err != nil {
			return err
		}
		point.Phase = "warmup"
		if len(warmMaintenance) >= 7201 {
			return fmt.Errorf("warmup timeline exceeds declared bound")
		}
		warmMaintenance = append(warmMaintenance, point)
		nextWarm = point.At.Add(b.cfg.Timeline)
		return nil
	})
	res["warmup_maintenance_timeline"] = warmMaintenance
	if warmGuard != "" {
		abort(warmGuard)
	}

	if cs.MatureSeed {
		before, err := b.matureDebtSnapshot()
		if err != nil {
			abort("mature seed census: " + err.Error())
		}
		seedSeconds := matureSeedDurationSeconds(b.cfg)
		needed := 2*6*((seedSeconds+b.cfg.GroupBucketSeconds-1)/b.cfg.GroupBucketSeconds+1) + 9
		res["mature_seed_precondition"] = map[string]any{"census": before, "required_free_slots": needed, "declared_kind_bound": 6, "duration_seconds": seedSeconds, "scope": "fixture estimate; admission and all host guards stay authoritative"}
		if int64(before.Capacity-before.Allocated) < needed {
			abort("insufficient physical slots for declared mature seed")
		}
		ph["seed_disable"] = time.Now()
		if err := b.transitionRetention(false); err != nil {
			abort("mature seed policy disable: " + err.Error())
		}
		ph["seed"] = time.Now()
		var seedTimeline []maintenancePoint
		var nextSeed time.Time
		guard := b.sleepGuardedObserved(time.Duration(seedSeconds)*time.Second, func() error {
			if b.cfg.Timeline <= 0 || time.Now().Before(nextSeed) {
				return nil
			}
			point, err := b.maintenancePoint()
			if err != nil {
				return err
			}
			point.Phase = "seed"
			seedTimeline = append(seedTimeline, point)
			nextSeed = point.At.Add(b.cfg.Timeline)
			return nil
		})
		res["mature_seed_timeline"] = seedTimeline
		ph["seed_end"] = time.Now()
		if guard != "" {
			abort("mature seed: " + guard)
		}
	}

	if b.cfg.OperatorProfile != "" && operator == nil {
		if !cs.Load || cs.Burst > 0 {
			abort("operator reference profile requires steady load")
		}
		var err error
		operator, err = b.prepareOperators(dir, operatorAfterWarmup)
		if err != nil {
			abort("operator setup: " + err.Error())
		}
		defer operator.close()
	}
	if cs.MatureSeed {
		var err error
		reserveStart, err = b.matureDebtSnapshot()
		if err != nil {
			abort("mature initial debt: " + err.Error())
		}
		need := uint64(math.Ceil(.2 * float64(b.cfg.Load.SensorPerSecond+b.cfg.Load.HTTPPerSecond) * b.cfg.Phases.Measure.Seconds()))
		res["mature_initial_debt"] = reserveStart
		res["protection_budget_at_measurement_start"] = b.protectionBudget()
		res["mature_initial_ready_required"] = need
		if reserveStart.RawReady < need || reserveStart.DerivedReady < need {
			abort("insufficient separately proved raw and derived seed debt")
		}
	}
	res["warmup_writer_samples"] = stopWarm()
	res["warmup_writer_samples_include_operator_setup"] = operator != nil
	if sqlEnabled {
		res["warmup_postgresql_statement_profile"] = statementDifference(warmSQL, b.sqlSnapshot())
	}
	if cs.SeedBacklog {
		b.applyRetention()
	}
	if b.cfg.AgedProfile != "" {
		physical, err := b.agedPhysicalBytes()
		res["aged_live_relations_before_bytes"] = physical
		if err != nil {
			abort("aged physical footprint: " + err.Error())
		}
		if physical <= 8<<30 {
			abort("aged live relations do not exceed assigned 8 GiB memory")
		}
	}
	if b.cfg.AgedProfile != "" && operator != nil {
		age := time.Since(operator.preparedAt)
		res["operator_cohort_age_before_measurement_ns"] = age.Nanoseconds()
		if age < time.Duration(b.cfg.RetentionSeconds+b.cfg.GroupBucketSeconds)*time.Second {
			abort("aged protected cohort has not crossed its real retention and bucket horizon")
		}
	}
	// Measurement: [T0, T1).
	writerdiag.Reset()
	stopBucketAudit := b.startBucketAudit()
	defer stopBucketAudit()
	gaps0 := b.env.Gateway.Spool.Stats().GapTotals
	s0 := b.snapshot()
	var sql0 statementSnapshot
	if sqlEnabled {
		sql0 = b.sqlSnapshot()
	}
	ph["measure"] = s0.At
	partialStart = &window{Start: s0.At, StartSeq: s0.JournalSeq}
	if a := b.env.Platform.Archive; a != nil {
		res["archive_native_frames_measure_start"] = a.Archiver.NativeFramePublicationInfo()
	}
	if operator != nil {
		b.activeOperator = operator
		operator.start(s0.At, b.cfg.Phases.Measure, b.env.PlatformURL())
		defer func() { b.activeOperator = nil }()
	}

	accountingCalls0, accountingTime0 := b.accountingCalls, b.accountingTime
	var maintenance []maintenancePoint
	var bucketAuditSamples []map[string]any
	nextBucketAudit := s0.At
	nextMaintenance := s0.At
	sampling := make(chan struct{})
	sampled := make(chan map[string]any, 1)
	go func() {
		if !b.diag {
			sampled <- nil
			return
		}
		sampled <- b.sampleWriter(sampling)
	}()
	// The spool is sampled through the drain too.
	spoolSampling := make(chan struct{})
	spoolSampled := make(chan map[string]any, 1)
	var stopSpoolOnce sync.Once
	stopSpoolSampling := func() { stopSpoolOnce.Do(func() { close(spoolSampling) }) }
	defer stopSpoolSampling()
	go func() {
		if !b.diag {
			spoolSampled <- nil
			return
		}
		spoolSampled <- b.sampleSpool(spoolSampling)
	}()
	profStop := make(chan struct{})
	profDone := make(chan struct{})
	go func() {
		defer close(profDone)
		if b.profile {
			b.cpuProfile(filepath.Join(dir, "cpu.pprof"), 0, b.cfg.Phases.Profile, profStop)
		}
	}()
	// Start diagnostic sampling before the measured policy transition. On an
	// early abort, preserve the CPU stream and stop collectors as well.
	diagnosticsStopped := false
	defer func() {
		if !diagnosticsStopped {
			close(sampling)
			close(profStop)
			observed := <-sampled
			if raw, err := json.MarshalIndent(observed, "", "  "); err == nil {
				if err := os.WriteFile(filepath.Join(dir, "early-writer-samples.json"), raw, 0600); err != nil {
					b.t.Logf("early writer diagnostics could not be saved: %v", err)
				}
			}
			<-profDone
		}
	}()
	if cs.MatureSeed {
		// T0 and operator scheduling precede this public plan/apply/readback;
		// transition and replanning costs belong to the measured window.
		ph["seed_resume"] = time.Now()
		// Keep observing the committed journal while the public transition
		// runs. The plan inspects the seeded stock and took 8.7 s in
		// e10-aged-diagnostic-385f8c8-a; with the observer waiting behind it,
		// escalations committed within 0.9 s were first seen 6.8 s after
		// their offer. Limits and the window are unchanged; only the
		// observation is no longer delayed by this goroutine's own call.
		resumed := make(chan error, 1)
		go func() { resumed <- b.transitionRetention(true) }()
		for waiting := true; waiting; {
			select {
			case err := <-resumed:
				if err != nil {
					abort("mature seed policy resume: " + err.Error())
				}
				waiting = false
			case <-time.After(b.accountingInterval()):
				if err := b.streamAccounting(); err != nil {
					abort("journal accounting during policy resume: " + err.Error())
				}
			}
		}
		res["mature_policy_resumed_at"] = time.Now()
	}
	if cs.Burst > 0 {
		b.startLoad(dir, cs)
	}
	if b.cfg.FaultProfile == catalogCrashProfile {
		b.crash = newCatalogCrash(s0.At)
	}
	var stall *producerStallControl
	if b.cfg.FaultProfile == "producer-stall-v1" {
		stall = &producerStallControl{Path: filepath.Join(dir, "producer-0.delivery-paused")}
		defer stall.cleanup()
	}
	end := s0.At.Add(b.cfg.Phases.Measure)
	midHeapTaken := false
	guard := ""
	var nextGuard time.Time
	if b.cfg.FaultProfile == "finite-overload-v1" {
		result := map[string]any{}
		res["finite_overload"] = result
		observe := func() error {
			now := time.Now()
			if !now.Before(end) {
				return fmt.Errorf("finite overload exceeded fault window")
			}
			if !now.Before(nextGuard) {
				if reason := b.guard(); reason != "" {
					return fmt.Errorf("%s", reason)
				}
				nextGuard = now.Add(5 * time.Second)
			}
			if err := b.streamAccounting(); err != nil {
				return err
			}
			if b.cfg.BucketAudit && !now.Before(nextBucketAudit) {
				bucketAuditSamples = append(bucketAuditSamples, map[string]any{"at": now, "cumulative": writerdiag.TakeBucketAudit()})
				nextBucketAudit = now.Add(time.Minute)
			}
			if b.cfg.Timeline > 0 && !now.Before(nextMaintenance) {
				point, err := b.maintenancePoint()
				if err != nil {
					return err
				}
				maintenance = append(maintenance, point)
				nextMaintenance = point.At.Add(b.cfg.Timeline)
			}
			return nil
		}
		if err := b.runFiniteOverload(dir, cs, observe, result); err != nil {
			guard = "finite overload: " + err.Error()
		}
	}
	for guard == "" && time.Now().Before(end) {
		if b.crash.due(time.Now()) {
			scanned := b.scanned
			killed, accepting := b.env.PGServer.Crash(b.t)
			b.crash.killed(killed, accepting, scanned)
		}
		if stall != nil {
			if err := stall.advance(time.Now(), s0.At, b.stats()); err != nil {
				guard = "producer stall qualification: " + err.Error()
				break
			}
		}
		if b.cfg.BucketAudit && !time.Now().Before(nextBucketAudit) {
			if len(bucketAuditSamples) > 62 {
				guard = "bucket audit samples exceed bounded qualification count"
				break
			}
			at := time.Now()
			bucketAuditSamples = append(bucketAuditSamples, map[string]any{"at": at, "cumulative": writerdiag.TakeBucketAudit()})
			nextBucketAudit = at.Add(time.Minute)
		}
		if !time.Now().Before(nextGuard) {
			if guard = b.guard(); guard != "" {
				break
			}
			nextGuard = time.Now().Add(5 * time.Second)
		}
		if err := b.streamAccounting(); err != nil {
			if !b.crash.tolerates(time.Now()) {
				guard = "streaming accounting: " + err.Error()
				break
			}
			b.crash.noteError(err)
		} else {
			b.crash.observed(time.Now(), b.scanned)
		}
		if b.cfg.Timeline > 0 && !time.Now().Before(nextMaintenance) {
			point, err := b.maintenancePoint()
			if err != nil && b.crash.tolerates(time.Now()) {
				b.crash.noteError(err)
				nextMaintenance = time.Now().Add(b.cfg.Timeline)
				continue
			}
			if err != nil {
				guard = "maintenance observation: " + err.Error()
				break
			}
			maintenance = append(maintenance, point)
			nextMaintenance = point.At.Add(b.cfg.Timeline)
		}
		if b.profile && !midHeapTaken && !time.Now().Before(s0.At.Add(b.cfg.Phases.Measure/2)) {
			// One heap profile at the middle of the measured window, to
			// attribute live memory while it matters. It reports the heap as
			// of the last completed collection and does not force one. Its
			// cost stays inside the measurements; nothing around it is
			// excluded.
			midHeapTaken = true
			began := time.Now()
			info := map[string]any{"at": began, "forces_gc": false}
			if f, err := os.OpenFile(filepath.Join(dir, "heap-mid.pprof"), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600); err != nil {
				info["error"] = err.Error()
			} else {
				if err := pprof.Lookup("heap").WriteTo(f, 0); err != nil {
					info["error"] = err.Error()
				}
				f.Close()
			}
			info["duration_ns"] = time.Since(began).Nanoseconds()
			res["mid_window_heap_profile"] = info
		}
		interval := b.accountingInterval()
		if b.cfg.Timeline > 0 {
			interval = min(interval, b.cfg.Timeline)
		}
		wait := time.After(min(interval, time.Until(end)))
		if cs.Burst > 0 {
			b.statMu.Lock()
			done := b.burstDone
			b.statMu.Unlock()
			select {
			case <-done:
				end = time.Now()
			case <-wait:
			}
			continue
		}
		<-wait
	}
	if stall != nil {
		res["producer_stall"] = stall
		if !stall.Complete && guard == "" {
			guard = "producer stall recovery was not proved before measurement end"
		}
	}
	if b.crash != nil {
		res["catalog_crash"] = b.crash
		if err := b.crash.verdict(); err != nil && guard == "" {
			guard = "catalog crash recovery: " + err.Error()
		}
	}
	s1 := b.snapshot()
	if sqlEnabled {
		res["postgresql_statement_profile"] = statementDifference(sql0, b.sqlSnapshot())
	}
	accountingCalls1, accountingTime1 := b.accountingCalls, b.accountingTime
	stopBucketAudit()
	snap := writerdiag.Take()
	if b.cfg.BucketAudit {
		bucketAuditSamples = append(bucketAuditSamples, map[string]any{"at": time.Now(), "cumulative": snap.BucketAudit})
		res["bucket_audit_cumulative_samples"] = bucketAuditSamples
	}
	// Keep measured facts even if later accounting fails. These remain
	// diagnostic-only until complete request and receipt accounting succeeds.
	res["measured_snapshots"] = map[string]any{"start": s0, "end": s1}
	if a := b.env.Platform.Archive; a != nil {
		res["archive_native_frames_measure_end"] = a.Archiver.NativeFramePublicationInfo()
	}
	if cs.MatureSeed {
		debt, err := b.matureDebtSnapshot()
		if err != nil {
			guard = "mature final debt: " + err.Error()
		} else {
			res["mature_final_debt"] = debt
			res["mature_final_debt_note"] = "post-window diagnostic; not credited to reserve counts or in-window debt/slot proof"
		}
	}
	res["measured_writer_diagnostics"] = snap
	close(sampling)
	close(profStop)
	diagnosticsStopped = true
	writerSamples := <-sampled
	<-profDone
	// These are diagnostic observations, including a failed measured window.
	// Preserve them before the guard aborts; a failed run must not lose the
	// timeline needed to distinguish growing custody debt from a short stall.
	res["postgresql_writer"] = writerSamples
	res["maintenance_timeline"] = maintenance
	res["maintenance_timeline_note"] = "closely bracketed measured-window observations; no post-drain point until successful drain; diagnostic only until complete accounting"
	// Post-accounting shares the container with PostgreSQL. Keep its GC
	// working-set target within half the existing 8 GiB hard envelope rather
	// than letting transient analysis copies double an already large heap.
	// The measured interval is over: no paid input/SLO observation changes.
	previousMemoryLimit := debug.SetMemoryLimit(-1)
	postMemoryLimit := min(previousMemoryLimit, int64(4<<30))
	debug.SetMemoryLimit(postMemoryLimit)
	defer debug.SetMemoryLimit(previousMemoryLimit)
	res["post_accounting_gc_memory_limit_bytes"] = postMemoryLimit
	res["post_accounting_gc_memory_limit_scope"] = "after measured T1 only; original hard container and PostgreSQL limits unchanged; no observations discarded"
	// A process killed during heavy post-accounting cannot run abort(). Keep
	// the measured diagnostics now, explicitly without final accounting or a
	// qualification verdict. This file never substitutes for summary.json.
	write(t, filepath.Join(dir, "measured-phase-diagnostic.json"), map[string]any{
		"status":      "UNQUALIFIED_PENDING_FULL_ACCOUNTING",
		"scope":       "measured diagnostics only; no acceptance without final summary and raw-ledger assessment",
		"measurement": res,
	})
	if guard != "" {
		stopSpoolSampling()
		res["gateway_spool"] = <-spoolSampled
		abort(guard)
	}

	// Drain: input stops; what was offered completes or is reported.
	ph["drain"] = time.Now()
	b.accountingDrainCutoff = false
	drainEnd := ph["drain"].Add(b.cfg.Phases.Drain)
	observe := func() error { return b.streamAccountingUntil(drainEnd) }
	drainErr, observeErr := stopWithObservation(func() error { return b.stopLoad(b.cfg.Phases.Drain) }, observe, b.accountingInterval())
	if observeErr != nil {
		stopSpoolSampling()
		<-spoolSampled
		abort("observing generator shutdown: " + observeErr.Error())
	}
	if err := observeDrain(drainEnd, 3*time.Second, 250*time.Millisecond, observe, b.env.Store().JournalHead); err != nil {
		stopSpoolSampling()
		<-spoolSampled
		abort("observing drain: " + err.Error())
	}
	accountingCallsDrain, accountingTimeDrain := b.accountingCalls-accountingCalls1, b.accountingTime-accountingTime1
	// What the gateway still holds and the gaps it declared, read before
	// the drain's watermark: a record not in the journal by DrainSeq was
	// still in the spool when this read passed it.
	gaps1 := b.env.Gateway.Spool.Stats().GapTotals
	held, pendErr := b.spoolHeld()
	drainSeq := b.env.Store().JournalHead()
	stopSpoolSampling()
	spoolSamples := <-spoolSampled
	if pendErr != nil {
		abort("reading the gateway spool: " + pendErr.Error())
	}

	// Post: everything heavy, outside the interval.
	ph["post"] = time.Now()
	w := window{Start: s0.At, End: s1.At, StartSeq: s0.JournalSeq, EndSeq: s1.JournalSeq, DrainSeq: drainSeq}
	offers, lastResponse, err := b.readLedgersForWindow(&w)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.readJournalTo(drainSeq, ph["post"].Add(b.cfg.Phases.Post)); err != nil {
		abort("reading the journal: " + err.Error())
	}
	comps := b.completionsForWindow(offers, &w)
	if b.cfg.DeliveryTrace {
		trace, err := snapshotDeliveryTrace(filepath.Join(b.env.Dir, "gateway-state", "delivery-trace.jsonl"), filepath.Join(dir, "delivery-trace.jsonl"), w)
		if err != nil {
			t.Fatal(err)
		}
		res["delivery_trace"] = trace
	}
	tallies := account(offers, comps, w)
	acc := map[string]any{}
	total := tally{}
	for kind, tl := range tallies {
		acc[kind] = map[string]any{"tally": tl, "offered_per_s": float64(tl.Offered) / w.seconds(), "committed_in_window_per_s": float64(tl.Arrivals) / w.seconds(),
			"latency_ms": percentiles(tl.LatencyMS), "latency_population": len(tl.LatencyMS), "latency_clock": "stored transaction timestamp; not commit completion"}
		if kind != kindEscalation {
			total.Offered += tl.Offered
			total.Arrivals += tl.Arrivals
			total.Missing += tl.Missing
			total.Late += tl.Late
			total.Failed += tl.Failed
		}
	}
	acc["durable_acknowledgment"] = b.acknowledgmentStats(offers, w)
	// Keep every consumed-receipt outcome for standalone burst/overload cases
	// too. This export is post-window and does not invent operator traffic.
	{
		if err := b.writeAckIdentityScope(filepath.Join(dir, "acknowledgment-identities.json")); err != nil {
			t.Fatal(err)
		}
		if err := b.writeAckPopulation(filepath.Join(dir, "acknowledgment-population.jsonl"), offers, w); err != nil {
			t.Fatal(err)
		}
		if b.cfg.FaultProfile == "finite-overload-v1" {
			control := res["finite_overload"].(map[string]any)
			// Window accounting already retains EVERY HTTP offer, including warmup.
			// Export their actual consumed final receipts separately so an empty
			// reported gateway queue cannot stand in for the handoff durability proof.
			if err := b.writeWarmHTTPAckPopulation(filepath.Join(dir, "warm-http-acknowledgments.jsonl"), offers, control["warm_settled_at"].(time.Time), w.DrainSeq); err != nil {
				t.Fatal(err)
			}
			control["warm_http_ack_population"] = "warm-http-acknowledgments.jsonl"
		}
		res["acknowledgment_population"] = "acknowledgment-population.jsonl"
	}
	if writesScheduleProof(b.cfg) {
		res["planned_operator_window_end"] = w.Start.Add(b.cfg.Phases.Measure)
		res["measurement_end_overrun_ns"] = w.End.Sub(w.Start.Add(b.cfg.Phases.Measure))
	}
	acc["records"] = map[string]any{"offered": total.Offered, "offered_per_s": float64(total.Offered) / w.seconds(),
		"committed_in_window": total.Arrivals, "committed_in_window_per_s": float64(total.Arrivals) / w.seconds(),
		"missing": total.Missing, "completed_in_drain": total.Late, "failed": total.Failed}
	dups := 0
	for _, n := range b.seenID {
		if n > 1 {
			dups += n - 1
		}
	}
	b.seen.each(func(_ string, n int) {
		if n > 1 {
			dups += n - 1
		}
	})
	acc["duplicate_record_events_in_journal"] = dups
	var expired map[string]bool
	if b.retained {
		if expired, err = b.expiredRequests(offers, w); err != nil {
			t.Fatal(err)
		}
	}
	httpOut, ledger := classifyHTTP(offers, b.httpEv, w, held, expired, gapDelta(gaps0, gaps1), unmatchedLimit)
	acc["http_outcomes"] = httpOut
	if b.cfg.FaultProfile == "finite-overload-v1" {
		for kind, tl := range tallies {
			if tl.Missing != 0 || tl.Failed != 0 || tl.FailedButRecorded != 0 || tl.Duplicates != 0 || tl.Reused != 0 {
				t.Errorf("finite overload incomplete %s accounting: %+v", kind, tl)
			}
		}
		if !acc["durable_acknowledgment"].(map[string]any)["complete"].(bool) || dups != 0 {
			t.Error("finite overload incomplete consumed-receipt accounting")
		}
		if httpOut.Answered != httpOut.Offered || httpOut.FinalOnTime+httpOut.FinalInDrain != httpOut.Offered || httpOut.FinalNotComplete != 0 || httpOut.PendingAtDeadline != 0 || httpOut.Missing != 0 || httpOut.Unexplained != 0 || httpOut.ForwardedGapRequests != 0 || httpOut.RejectedGapRequests != 0 || httpOut.UnknownGapRequests != 0 {
			t.Error("finite overload incomplete HTTP dispositions")
		}
	}
	if len(ledger) > 0 {
		write(t, filepath.Join(dir, "unmatched.json"), map[string]any{"window": w, "outcomes": httpOut, "limit_per_class": unmatchedLimit, "requests": ledger})
	}
	acc["journal_request_fields"] = map[string]any{"note": "since the bench started: record events carrying request_id (and stage and completeness)", "events": b.reqFields,
		"bytes": b.reqFieldBytes, "bytes_per_event": float64(b.reqFieldBytes) / float64(max(1, b.reqFields))}
	if b.retained {
		acc["retention"] = retentionAccount(b.eachRecord, time.Duration(b.cfg.RetentionSeconds)*time.Second, w, s0.Ret, s1.Ret)
	}
	if cs.Burst > 0 {
		burst := burstTimes(comps, s0.At, lastResponse)
		burst["historical_clock"] = "stored transaction timestamp, not durable commit completion"
		ack := acc["durable_acknowledgment"].(map[string]any)[kindHTTP].(ackTally)
		burst["acknowledgment_complete"] = ack.Complete
		if !ack.Last.IsZero() {
			burst["last_acknowledgment_after_last_response_ms"] = float64(ack.Last.Sub(lastResponse)) / float64(time.Millisecond)
		}
		acc["burst"] = burst
	}
	heap, _ := os.OpenFile(filepath.Join(dir, "heap.pprof"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	pprof.Lookup("allocs").WriteTo(heap, 0)
	heap.Close()
	elapsed := w.seconds()
	res["phase_starts"] = ph
	res["window"] = map[string]any{"start": w.Start, "end": w.End, "seconds": elapsed, "journal_start": w.StartSeq, "journal_end": w.EndSeq, "journal_drain_end": w.DrainSeq}
	if drainErr != nil {
		res["drain_error"] = drainErr.Error()
	}
	res["drain_seconds"] = ph["post"].Sub(ph["drain"]).Seconds()
	res["accounting"] = acc
	res["accounting_observer"] = map[string]any{"streaming": b.cfg.StreamAccounting, "poll_seconds": b.accountingInterval().Seconds(), "read_timeout_seconds": accountingReadTimeout.Seconds(), "calls_in_window": accountingCalls1 - accountingCalls0, "calls_during_drain": accountingCallsDrain, "read_seconds_during_drain": accountingTimeDrain.Seconds(), "observes_shutdown_and_drain": b.cfg.StreamAccounting, "drain_read_cutoff_reached": b.accountingDrainCutoff, "read_seconds_in_window": (accountingTime1 - accountingTime0).Seconds(), "pins_journal": false}
	if b.cfg.Timeline > 0 {
		point, err := b.maintenancePoint()
		if err != nil {
			abort("final maintenance observation: " + err.Error())
		}
		point.Phase = "post"
		maintenance = append(maintenance, point)
		res["maintenance_timeline"] = maintenance
		res["maintenance_timeline_note"] = "closely bracketed service counters and bounded metadata/group-descriptor snapshots, not one atomic cross-service observation; no evidence payload/member scans or history pinning; final point after drain"
	}
	res["producer_history"] = b.stats()
	if b.env.Platform.Archive != nil {
		res["archive_placement_hints"] = b.env.Platform.Archive.Archiver.PlacementHintsInfo()
	}
	res["snapshots"] = map[string]any{"start": s0, "end": s1}
	storeResult := map[string]any{"commits": s1.Commits - s0.Commits, "backend_reads": s1.Reads - s0.Reads, "backend_writes": s1.Writes - s0.Writes,
		"writer_time_s": (s1.WriterTime - s0.WriterTime).Seconds(), "writer_lanes": s1.WriterLanes.Mode, "group": b.env.Store().GroupCommitStats(),
		"lane_counters_start": s0.WriterLanes, "lane_counters_end": s1.WriterLanes}
	if s1.WriterLanes.Mode == 3 {
		storeResult["summed_successful_attempt_hold_share"] = (s1.WriterTime - s0.WriterTime).Seconds() / elapsed
	} else {
		storeResult["writer_busy_share"] = (s1.WriterTime - s0.WriterTime).Seconds() / elapsed
	}
	res["store"] = storeResult
	res["catalog_outcome_encoding"] = b.env.Platform.Retention.CatalogOutcomeEncoding()
	// How HTTP records were stored in this case. A run that asked for the
	// grouped layout must show that eligible exchanges really took it: a
	// fallback to the ordinary layout would measure the wrong thing.
	groupedNow := b.env.Store().GroupedHTTPAdmission()
	groupedHTTP := map[string]any{"requested": benchmarkGroupedHTTP == "1", "enabled": groupedNow.Enabled,
		"producer_records": groupedNow.ProducerRecords - groupedAtStart.ProducerRecords, "eligible_records": groupedNow.Eligible - groupedAtStart.Eligible,
		"grouped_records": groupedNow.Grouped - groupedAtStart.Grouped, "since_store_open": groupedNow,
		"scope": "producer records committed during this case, setup to summary; eligible minus grouped stayed on the ordinary layout"}
	groupedHTTP["fallback_records"] = (groupedNow.Eligible - groupedAtStart.Eligible) - (groupedNow.Grouped - groupedAtStart.Grouped)
	res["grouped_http"] = groupedHTTP
	if benchmarkGroupedHTTP == "1" && (!groupedNow.Enabled || groupedNow.Grouped == groupedAtStart.Grouped || groupedHTTP["fallback_records"].(uint64) != 0) {
		t.Errorf("the grouped HTTP layout was requested and not fully used: %+v", groupedHTTP)
	}
	if benchmarkGroupedHTTP != "1" && groupedNow.Grouped != 0 {
		t.Errorf("HTTP records were grouped without the layout being requested: %+v", groupedHTTP)
	}
	if b.cfg.ReferenceProfile != "" {
		res["reference_profile"] = map[string]any{"name": b.cfg.ReferenceProfile, "settings": refprofile.Reference(), "postgresql_profile": os.Getenv("SENTRY_PGTEST_RESOURCE_PROFILE")}
	}
	if d := b.env.Platform.Detector; d != nil {
		refused, last := d.ProtectionRefusals()
		res["protection_budget_at_end"] = b.protectionBudget()
		res["incident_protection_seconds"] = b.cfg.IncidentProtectionSeconds
		res["protection_capacity_refusals"] = map[string]any{"since_start": refused, "last": last, "scope": "incident citations recorded without protection because the protected-evidence budget was full; a healthy qualification requires zero"}
	}
	res["retention_counters"] = map[string]any{"raw_expired": s1.Retention.RawExpired - s0.Retention.RawExpired, "derived_expired": s1.Retention.DerivedExpired - s0.Retention.DerivedExpired,
		"intent_rows": s1.Retention.IntentRows - s0.Retention.IntentRows, "transactions": s1.Retention.Transactions - s0.Retention.Transactions,
		"writer_time_s": (s1.Retention.WriterTime - s0.Retention.WriterTime).Seconds(), "max_hold_ms": s1.Retention.MaxHold.Milliseconds(), "batch_end": s1.Retention.Batch, "selection_batch_end": s1.Retention.SelectionBatch}
	res["go"] = map[string]any{"alloc_bytes_per_s": float64(s1.Mem.TotalAlloc-s0.Mem.TotalAlloc) / elapsed, "mallocs_per_s": float64(s1.Mem.Mallocs-s0.Mem.Mallocs) / elapsed,
		"gc_cycles": s1.Mem.NumGC - s0.Mem.NumGC, "gc_pause_ms": float64(s1.Mem.PauseTotalNs-s0.Mem.PauseTotalNs) / 1e6,
		"heap_inuse_bytes": s1.Mem.HeapInuse, "gomaxprocs": runtime.GOMAXPROCS(0), "num_cpu": runtime.NumCPU(), "runtime": diffHists(s0.Hists, s1.Hists)}
	if s0.ProcIO != nil && s1.ProcIO != nil {
		io := map[string]any{"note": "PostgreSQL's live processes only (a backend that exited during the interval is not counted); read_bytes and write_bytes reached storage, rchar and wchar include the page cache"}
		for k, v := range s1.ProcIO {
			io[k+"_per_s"] = float64(v-s0.ProcIO[k]) / elapsed
		}
		res["postgresql_process_io"] = io
	}
	res["postgresql_writer"] = writerSamples
	res["gateway_spool"] = spoolSamples
	if b.env.Platform.Archive != nil {
		cfg := b.env.Platform.Archive.Archiver.Config()
		res["archive_configuration"] = map[string]any{"mode": b.cfg.ArchiveMode, "segment_max_bytes": cfg.SegmentMaxBytes, "segment_max_records": cfg.SegmentMaxRecords, "segment_max_age_ns": cfg.SegmentMaxAge, "overdue_after_ns": cfg.OverdueAfter, "evict_local_after_ns": cfg.EvictLocalAfter, "scope": "local directory or test-only S3 fixture; no real AWS qualification"}
		var health contract.Health
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := b.env.AdminClient().Do(ctx, "GET", "/v1/health", nil, &health)
		cancel()
		res["health_after_sampled_at"] = time.Now().UTC()
		if err != nil {
			res["health_after_error"] = err.Error()
		} else {
			res["health_after"] = health
		}
	}
	res["postgresql_after"] = b.pgStats()
	if b.cfg.AgedProfile != "" {
		logical, err := agedLogicalBytes(res["postgresql_after"].(map[string]any))
		res["aged_live_logical_after_bytes"] = logical
		res["aged_footprint_note"] = "before: allocated current live-group and ordinary relation/index bytes; after: exact live key+value lengths excluding retired/orphan/native-control rows; not a claim every payload page was read"
		if err == nil && logical <= 8<<30 {
			err = fmt.Errorf("retained live logical catalog does not exceed assigned 8 GiB memory")
		}
		res["aged_size_gate_complete"] = err == nil
		if err != nil {
			res["aged_size_gate_error"] = err.Error()
			t.Errorf("aged size gate: %v", err)
		}
	}
	// Read retry reasons only in the post phase. A diagnostic run whose
	// retention worker is failing must not look like ordinary capacity lag.
	var workFailures []map[string]any
	if err := b.env.Store().View(func(tx *store.Tx) error {
		return tx.ForEach("work_items", "", "", func(_ string, raw []byte) error {
			var item struct {
				Queue     string `json:"queue"`
				Attempts  int    `json:"attempts"`
				LastError string `json:"last_error"`
			}
			if err := json.Unmarshal(raw, &item); err != nil {
				return err
			}
			if item.LastError != "" {
				workFailures = append(workFailures, map[string]any{"queue": item.Queue, "attempts": item.Attempts, "error": item.LastError})
			}
			if len(workFailures) >= 64 {
				return store.ErrStop
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	res["worker_failures_post"] = workFailures
	// Local fixture logs stay owner-only with the other diagnostic files;
	// publishing them requires inspection, like profiles and generator ledgers.
	if err := os.WriteFile(filepath.Join(dir, "platform.log"), []byte(b.env.PlatformLogs.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	if b.cfg.BucketAudit {
		auditErr := auditCoverage(snap.BucketAudit)
		res["bucket_audit_namespace_coverage_complete"] = auditErr == nil
		if auditErr != nil {
			res["bucket_audit_error"] = auditErr.Error()
			t.Errorf("incomplete namespace audit: %v", auditErr)
		}
		measurementErr := auditMeasurementCoverage(snap.BucketAudit, s0.At, s1.At)
		res["bucket_audit_measurement_coverage_complete"] = measurementErr == nil
		if measurementErr != nil {
			res["bucket_audit_measurement_error"] = measurementErr.Error()
			t.Errorf("incomplete measurement audit: %v", measurementErr)
		}
	}
	if operator != nil {
		operator.expiryCrossed = time.Since(operator.preparedAt) > time.Duration(b.cfg.RetentionSeconds+b.cfg.GroupBucketSeconds)*time.Second
		if err := operator.verifyAndRelease(b.env.PlatformURL()); err != nil {
			operator.mu.Lock()
			operator.failure = errors.Join(operator.failure, err)
			operator.mu.Unlock()
			res["operator_verification_error"] = err.Error()
			t.Errorf("operator/protection qualification: %v", err)
		}
		res["operator"] = operator.result()
	}
	if cs.MatureSeed {
		rec := acc["records"].(map[string]any)
		incoming := uint64(max(rec["offered"].(int), rec["committed_in_window"].(int)))
		incoming = max(incoming, uint64(math.Ceil(float64(b.cfg.Load.SensorPerSecond+b.cfg.Load.HTTPPerSecond)*w.seconds())))
		sensorIncoming := uint64(max(tallies[kindSensor].Offered, tallies[kindSensor].Arrivals))
		sensorIncoming = max(sensorIncoming, uint64(math.Ceil(float64(b.cfg.Load.SensorPerSecond)*w.seconds())))
		if b.retirementSpans == nil {
			t.Error("mature reserve collection observers missing")
		} else {
			ledger, done, err := b.retirementSpans.capture(w.Start, w.Start.Add(b.cfg.Phases.Measure), w.End)
			write(t, filepath.Join(dir, "retirement-spans.json"), ledger)
			if err != nil {
				t.Errorf("mature reserve observations: %v", err)
				res["mature_reserve_error"] = err.Error()
			} else {
				assessment, err := assessMatureReserve(reserveStart, incoming, sensorIncoming, done)
				res["mature_reserve_assessment"] = assessment
				if err != nil {
					res["mature_reserve_error"] = err.Error()
					t.Errorf("mature reserve: %v", err)
				}
				if benchmarkGroupedHTTP == "1" {
					// Grouped exchanges are collected by dropping their
					// group, so the same twenty percent reserve is asked of
					// that population on its own. The ordinary layout has
					// no such population and must show none.
					httpAssessment, err := assessHTTPGroupReserve(incoming-min(incoming, sensorIncoming), done)
					res["mature_reserve_http_groups"] = httpAssessment
					if err != nil {
						res["mature_reserve_http_groups_error"] = err.Error()
						t.Errorf("mature reserve, HTTP groups: %v", err)
					}
				} else if done.NativeHTTPRaw != 0 || done.NativeHTTPDerived != 0 {
					t.Errorf("an ordinary run collected HTTP evidence groups: %+v", done)
				}
			}
		}
	}
	if cs.Load && writesScheduleProof(b.cfg) && b.cfg.FaultProfile != "finite-overload-v1" {
		planned := w
		planned.End = w.Start.Add(b.cfg.Phases.Measure)
		var late func(due, actual int64) bool
		if b.crash != nil {
			late = b.crash.lateOffer
		}
		schedule, err := assessOfferedSchedule(b.ledgers, b.cfg.Load, planned, late)
		res["offered_schedule"] = schedule
		if err != nil {
			res["offered_schedule_error"] = err.Error()
			t.Errorf("offered workload is incomplete: %v", err)
		}
	}
	res["group_key_routing"] = b.env.Store().GroupKeyRoutingStatistics()
	res["group_summary_encode_attempts_total"] = b.env.Store().GroupSummaryEncodes()
	write(t, filepath.Join(dir, "summary.json"), res)
	write(t, filepath.Join(dir, "writer.json"), map[string]any{"snapshot": snap, "phase_nesting": writerdiag.PhaseNesting})
	if err := os.WriteFile(filepath.Join(dir, "report.txt"), []byte(reportText(cs, w, tallies, acc, res, writerSamples)), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := acc["records"].(map[string]any)
	t.Logf("case %s: %.0f s; records offered %d (%.0f/s), committed in window %.0f/s, missing %d, in drain %d; writer lanes %v",
		cs.Name, elapsed, total.Offered, rec["offered_per_s"], rec["committed_in_window_per_s"], total.Missing, total.Late, storeResult["writer_lanes"])
	if drainErr != nil {
		t.Fatalf("generator/drain failed after recording the result: %v", drainErr)
	}
}

// readLedgers reads every generator ledger written so far into offers:
// each sensor record (failed when it was refused or never delivered),
// the escalation each probe should raise, each HTTP request. It returns
// the last HTTP response time too.
func (b *bench) readLedgers() ([]offer, time.Time, error) {
	return b.readLedgersForWindow(nil)
}

// Read the entire original ledger, but expand sensor batches only when their
// capture time belongs to this actual window. Old sensor offers cannot enter
// its offered population; committed arrivals are counted independently by
// journal sequence. Keep ALL HTTP offers so late pre-window requests retain
// the original Final/Abandoned/Open completion selection and arrival count.
// Raw ledgers, source settlement and full-history duplicate tracking stay intact.
func (b *bench) readLedgersForWindow(w *window) ([]offer, time.Time, error) {
	type rec struct {
		at     time.Time
		probe  bool
		failed bool
		acked  bool
		ack    time.Time
	}
	recs := map[[2]uint64]*rec{}
	capturedThrough := map[int]uint64{}
	var offers []offer
	var lastResp time.Time
	for _, path := range b.ledgers {
		f, err := os.Open(path)
		if err != nil {
			return nil, lastResp, err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<24)
		for sc.Scan() {
			var l ledgerLine
			if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
				f.Close()
				return nil, lastResp, fmt.Errorf("%s: %w", path, err)
			}
			switch l.K {
			case "seal":
				// Valid generator allocations increase independently per source.
				// Check every batch, including discarded warmup batches: otherwise
				// a repeated identity outside the window could silently change the
				// old reader's last-seal-wins interpretation of a selected offer.
				if l.P < 0 || l.P >= producers || l.N <= 0 || l.Q == 0 || uint64(l.N-1) > math.MaxUint64-l.Q || l.Q <= capturedThrough[l.P] {
					f.Close()
					return nil, lastResp, fmt.Errorf("%s: invalid or repeated sensor allocation source%d sequence%d count%d", path, l.P, l.Q, l.N)
				}
				capturedThrough[l.P] = l.Q + uint64(l.N-1)
				if w != nil && (time.Unix(0, l.O).Before(w.Start) || !time.Unix(0, l.O).Before(w.End)) {
					continue
				}
				for i := 0; i < l.N; i++ {
					q := l.Q + uint64(i)
					recs[[2]uint64{uint64(l.P), q}] = &rec{at: time.Unix(0, l.O), probe: q == l.Probe, failed: l.E != ""}
				}
			case "ack":
				bad := map[uint64]bool{}
				for _, q := range l.Bad {
					bad[q] = true
				}
				for i := 0; i < l.N; i++ {
					q := l.Q + uint64(i)
					if r := recs[[2]uint64{uint64(l.P), q}]; r != nil {
						r.acked = true
						r.failed = r.failed || l.E != "" || bad[q]
						if !r.failed && l.T > 0 {
							r.ack = time.Unix(0, l.T)
						}
					}
				}
			case "h":
				offers = append(offers, offer{Kind: kindHTTP, Key: l.ID, At: time.Unix(0, l.T), Failed: l.E != "" || l.ID == "" || l.S >= 500, Status: l.S})
				if r := time.Unix(0, l.R); r.After(lastResp) {
					lastResp = r
				}
			}
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return nil, lastResp, err
		}
	}
	for k, r := range recs {
		id := contract.EvidenceIdentity{Installation: b.gcfg.Installation, Target: b.gcfg.Target, Producer: producerName(int(k[0])), Epoch: b.gcfg.sourceEpoch(int(k[0])), Sequence: k[1]}.EvidenceID()
		failed := r.failed || !r.acked
		offers = append(offers, offer{Kind: kindSensor, Key: id, At: r.at, Ack: r.ack, Failed: failed})
		if r.probe {
			offers = append(offers, offer{Kind: kindEscalation, Key: strconv.FormatInt(r.at.UnixNano(), 10), At: r.at, Failed: failed})
		}
	}
	return offers, lastResp, nil
}

const accountingReadTimeout = 10 * time.Second

func (b *bench) accountingInterval() time.Duration {
	if b.cfg.StreamAccounting && b.cfg.AccountingPollMS > 0 {
		return time.Duration(b.cfg.AccountingPollMS) * time.Millisecond
	}
	return 5 * time.Second
}

// The observer does not register a protected consumer. The journal can expire
// normally; a lagging or restored observer fails the run instead of skipping.
func (b *bench) streamAccounting() error {
	return b.streamAccountingUntil(time.Time{})
}

func (b *bench) streamAccountingUntil(until time.Time) error {
	if !b.cfg.StreamAccounting {
		return nil
	}
	if !b.accountingBound {
		b.accountingHistory = b.env.Store().Incarnation()
		b.accountingBound = true
	}
	deadline := time.Now().Add(accountingReadTimeout)
	limited := !until.IsZero() && until.Before(deadline)
	if limited {
		deadline = until
	}
	err := b.readJournalTo(b.env.Store().JournalHead(), deadline)
	if drainBoundaryReached(err, until, limited) {
		b.accountingDrainCutoff = true
		return nil
	}
	return err
}

// readJournal reads the journal past what was read before, to its head.
func (b *bench) readJournal() {
	if err := b.readJournalTo(b.env.Store().JournalHead(), time.Time{}); err != nil {
		b.t.Fatal(err)
	}
}

// readJournalTo reads the journal past what was read before up to the
// watermark limit, failing when the deadline (zero: none) comes first:
// record events (sensor and observation) and new-incident escalations.
func (b *bench) readJournalTo(limit uint64, deadline time.Time) (err error) {
	started := time.Now()
	b.accountingCalls++
	ctx := context.Background()
	if !deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	defer func() {
		b.accountingTime += time.Since(started)
		if err == nil {
			err = ctx.Err()
		}
		if err == nil && b.accountingBound && b.env.Store().Incarnation() != b.accountingHistory {
			err = fmt.Errorf("accounting restore incarnation changed")
		}
	}()
	if b.accountingBound && b.env.Store().Incarnation() != b.accountingHistory {
		return fmt.Errorf("accounting restore incarnation changed")
	}
	if b.httpEv == nil {
		b.httpEv = map[string]*httpEvidence{}
	}
	for b.scanned < limit {
		if !deadline.IsZero() && time.Now().After(deadline) {
			return fmt.Errorf("%w: read to %d of %d by the deadline", context.DeadlineExceeded, b.scanned, limit)
		}
		events, _, _, _, err := b.env.Store().ReadEventsContext(ctx, b.scanned, 4096, 1<<26, nil)
		visibleAt := time.Now()
		if err != nil {
			return err
		}
		if len(events) == 0 {
			return fmt.Errorf("the journal ends at %d, before %d", b.scanned, limit)
		}
		for _, ev := range events {
			if ev.Sequence > limit {
				return nil
			}
			if ev.Sequence != b.scanned+1 {
				return fmt.Errorf("accounting journal jumped from %d to %d", b.scanned, ev.Sequence)
			}
			b.scanned = ev.Sequence
			switch ev.Type {
			case contract.EventSensorRecorded:
				var d contract.SensorEventData
				if json.Unmarshal(ev.Data, &d) == nil {
					c := completion{Kind: kindSensor, Key: d.EvidenceID, Seq: ev.Sequence, Observed: d.ObservedAt, Done: d.LocalDurableAt, VisibleAt: visibleAt}
					b.recordLog.add(c)
					b.seen.note(d.EvidenceID)
				}
			case contract.EventObservationRecorded:
				var d contract.ObservationEventData
				if json.Unmarshal(ev.Data, &d) == nil {
					c := completion{Kind: kindHTTP, Key: d.EvidenceID, Seq: ev.Sequence, Observed: d.ObservedAt, Done: d.LocalDurableAt, VisibleAt: visibleAt}
					b.recordLog.add(c)
					b.seen.note(d.EvidenceID)
					if _, ok := b.obsByID[d.EvidenceID]; !ok {
						b.obsByID[d.EvidenceID] = c
					}
					b.noteRequest(d, c)
				}
			case contract.EventEscalationRaised:
				var d contract.EscalationEventData
				if json.Unmarshal(ev.Data, &d) == nil && d.Reason == "new_incident" {
					b.escalated = append(b.escalated, completion{Kind: kindEscalation, Key: strconv.FormatInt(d.SourceObservedAt.UnixNano(), 10), Seq: ev.Sequence, Observed: d.SourceObservedAt, Done: d.EscalatedAt, VisibleAt: visibleAt})
				}
			}
		}
	}
	if b.accountingBound && b.env.Store().Incarnation() != b.accountingHistory {
		return fmt.Errorf("accounting restore incarnation changed")
	}
	return ctx.Err()
}

// noteRequest files an observation event under the request it names:
// the first event of each stage of its transaction record.
func (b *bench) noteRequest(d contract.ObservationEventData, c completion) {
	if d.RequestID == "" {
		return
	}
	b.reqFields++
	b.reqFieldBytes += len(`,"request_id":""`) + len(d.RequestID)
	if d.Stage != "" {
		b.reqFieldBytes += len(`,"stage":""`) + len(d.Stage)
	}
	if d.Completeness != "" {
		b.reqFieldBytes += len(`,"completeness":""`) + len(d.Completeness)
	}
	c.Completeness = d.Completeness
	if d.Kind != contract.KindHTTPTransaction {
		return
	}
	e := b.httpEv[d.RequestID]
	if e == nil {
		e = &httpEvidence{}
		b.httpEv[d.RequestID] = e
	}
	slot := map[string]**completion{contract.StageOpen: &e.Open, contract.StageFinal: &e.Final, contract.StageAbandoned: &e.Abandoned}[d.Stage]
	if slot != nil && *slot == nil {
		*slot = &c
	}
}

// completions maps the journal to the offers' keys: sensor and
// escalation completions directly, an HTTP request through the request
// ID its record events carry (its final record, else its abandoned one,
// else its open one). Nothing is looked up in the catalog, where
// retention may have expired the request's transaction since.
func (b *bench) completions(offers []offer) []completion {
	return b.completionsForWindow(offers, nil)
}

// Keep every arrival by journal watermark, including captures before T0, and
// every older completion of an in-window offered identity (reuse/duplicates).
// This avoids rebuilding a second index of all warmup completions during post.
func (b *bench) completionsForWindow(offers []offer, w *window) []completion {
	type identity struct{ kind, key string }
	needed := map[identity]bool{}
	if w != nil {
		for _, o := range offers {
			if !o.At.Before(w.Start) && o.At.Before(w.End) {
				needed[identity{o.Kind, o.Key}] = true
			}
		}
	}
	out := make([]completion, 0, len(offers))
	add := func(c completion) {
		if w == nil || c.Seq > w.StartSeq && c.Seq <= w.DrainSeq || needed[identity{c.Kind, c.Key}] {
			out = append(out, c)
		}
	}
	b.eachSensor(add)
	for _, c := range b.escalated {
		add(c)
	}
	for _, o := range offers {
		if o.Kind != kindHTTP || o.Key == "" {
			continue
		}
		c, ok := b.httpByReq[o.Key]
		if !ok {
			e := b.httpEv[o.Key]
			f := e.firstBy(math.MaxUint64)
			if f == nil {
				continue
			}
			c = completion{Kind: kindHTTP, Key: o.Key, Seq: f.Seq, Observed: f.Observed, Done: f.Done}
			if f == e.Final {
				b.httpByReq[o.Key] = c
			}
		}
		add(c)
	}
	return out
}

// unmatchedLimit bounds each class of the proof ledger (unmatched.json).
const unmatchedLimit = 1000

// spoolHeld names the requests whose records the gateway spool holds:
// sealed and not yet delivered, or refused by the platform (a refusal
// wins over a pending record of the same request).
func (b *bench) spoolHeld() (map[string]spoolHold, error) {
	out := map[string]spoolHold{}
	for _, rejected := range []bool{false, true} {
		read := b.env.Gateway.Spool.PendingWindow
		if rejected {
			read = b.env.Gateway.Spool.RejectedWindow
		}
		var after uint64
		for {
			ps, err := read(after, 1024)
			if err != nil {
				return nil, err
			}
			if len(ps) == 0 {
				break
			}
			for _, p := range ps {
				after = p.Seq
				id := ""
				switch r := p.Record; {
				case r.HTTP != nil:
					id = r.HTTP.RequestID
				case r.Segment != nil:
					id = r.Segment.RequestID
				}
				if id != "" {
					out[id] = spoolHold{Seq: p.Seq, Rejected: rejected, Reason: p.Reason}
				}
			}
		}
	}
	return out, nil
}

// expiredRequests names the HTTP requests offered inside w whose evidence
// retention has expired since (its record has a tombstone), read in
// catalog transactions of at most 1000 lookups.
func (b *bench) expiredRequests(offers []offer, w window) (map[string]bool, error) {
	byEvidence := map[string]string{}
	for _, o := range offers {
		if o.Kind != kindHTTP || o.Key == "" || o.At.Before(w.Start) || !o.At.Before(w.End) {
			continue
		}
		if f := b.httpEv[o.Key].firstBy(w.DrainSeq); f != nil {
			byEvidence[f.Key] = o.Key
		}
	}
	ids := make([]string, 0, len(byEvidence))
	for id := range byEvidence {
		ids = append(ids, id)
	}
	out := map[string]bool{}
	for len(ids) > 0 {
		chunk := ids[:min(1000, len(ids))]
		ids = ids[len(chunk):]
		err := b.env.Store().View(func(tx *store.Tx) error {
			for _, id := range chunk {
				tomb, err := tx.RecordTombstone(id)
				if err != nil {
					return err
				}
				if tomb != nil {
					out[byEvidence[id]] = true
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// sampleSpool samples the gateway spool once a second until stop: its use
// against its bound, the records it holds and the oldest one's age.
func (b *bench) sampleSpool(stop <-chan struct{}) map[string]any {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var n, nearFull, maxPending int
	var limit, maxUsed int64
	var maxAge time.Duration
	for {
		select {
		case <-stop:
			return map[string]any{"samples": n, "max_bytes": limit, "max_used_bytes": maxUsed, "samples_at_90_percent_or_more": nearFull,
				"max_pending_records": maxPending, "max_oldest_pending_age_s": maxAge.Seconds()}
		case now := <-tick.C:
			st := b.env.Gateway.Spool.Stats()
			n++
			limit, maxUsed, maxPending = st.MaxBytes, max(maxUsed, st.UsedBytes), max(maxPending, st.PendingRecords)
			if st.MaxBytes > 0 && st.UsedBytes*10 >= st.MaxBytes*9 {
				nearFull++
			}
			if st.OldestPendingAt != nil {
				maxAge = max(maxAge, now.Sub(*st.OldestPendingAt))
			}
		}
	}
}

// burstTimes reports the E03 burst targets: the first usable evidence
// after the burst started, and the last record's durability after the
// last response.
func burstTimes(comps []completion, start, lastResponse time.Time) map[string]any {
	var first, last time.Time
	for _, c := range comps {
		if c.Kind != kindHTTP || c.Done.Before(start) {
			continue
		}
		if first.IsZero() || c.Done.Before(first) {
			first = c.Done
		}
		if c.Done.After(last) {
			last = c.Done
		}
	}
	out := map[string]any{"first_evidence_after_start_ms": 0.0, "last_durable_after_last_response_ms": 0.0}
	if !first.IsZero() {
		out["first_evidence_after_start_ms"] = msBetween(start, first)
		out["last_durable_after_last_response_ms"] = msBetween(lastResponse, last)
	}
	return out
}

func (b *bench) cpuProfile(path string, delay, d time.Duration, stop <-chan struct{}) {
	select {
	case <-time.After(delay):
	case <-stop:
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	if pprof.StartCPUProfile(f) != nil {
		return
	}
	select {
	case <-time.After(d):
	case <-stop:
	}
	pprof.StopCPUProfile()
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

// pgConn connects as the schema owner with a statement timeout, so no
// statistics query can run unbounded.
func (b *bench) pgConn(dsn string) (*pgx.Conn, error) {
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Exec(context.Background(), "SET statement_timeout = '60s'"); err != nil {
		conn.Close(context.Background())
		return nil, err
	}
	return conn, nil
}

// pgCounters reads PostgreSQL's cheap cumulative counters for the
// catalog: WAL position, the catalog table's tuple, block and vacuum
// counters (n_live_tup and n_dead_tup are estimates), and client
// backends' relation I/O. A block read is a buffer miss handed to the
// operating system, which may have it cached: it is not a storage read.
func (b *bench) pgCounters() map[string]any {
	conn, err := b.pgConn(b.env.PG.OwnerDSN)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer conn.Close(context.Background())
	ctx := context.Background()
	out := map[string]any{}
	var wal int64
	if err := conn.QueryRow(ctx, "SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), '0/0')::bigint").Scan(&wal); err == nil {
		out["wal_lsn_bytes"] = wal
	}
	var ins, upd, hot, del, live, dead, av, heapR, heapH, idxR, idxH, toastR, toastH int64
	err = conn.QueryRow(ctx, `WITH data_relations(oid) AS (
        SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1::text AND c.relkind IN ('r','m')
    ) SELECT coalesce(sum(s.n_tup_ins),0)::bigint,coalesce(sum(s.n_tup_upd),0)::bigint,coalesce(sum(s.n_tup_hot_upd),0)::bigint,coalesce(sum(s.n_tup_del),0)::bigint,
        coalesce(sum(s.n_live_tup),0)::bigint,coalesce(sum(s.n_dead_tup),0)::bigint,coalesce(sum(s.autovacuum_count),0)::bigint,
        coalesce(sum(io.heap_blks_read),0)::bigint,coalesce(sum(io.heap_blks_hit),0)::bigint,coalesce(sum(io.idx_blks_read),0)::bigint,coalesce(sum(io.idx_blks_hit),0)::bigint,coalesce(sum(io.toast_blks_read),0)::bigint,coalesce(sum(io.toast_blks_hit),0)::bigint
        FROM data_relations d JOIN pg_class c ON c.oid=d.oid AND c.relkind='r' JOIN pg_stat_user_tables s ON s.relid=d.oid JOIN pg_statio_user_tables io USING(relid)`, b.schema).
		Scan(&ins, &upd, &hot, &del, &live, &dead, &av, &heapR, &heapH, &idxR, &idxH, &toastR, &toastH)
	if err == nil {
		out["catalog_scope"] = "all schema heap/partition/control relations; historical catalog_entries counter label"
		out["catalog_entries"] = map[string]int64{"inserted": ins, "updated": upd, "hot_updated": hot, "deleted": del, "live_estimate": live, "dead_estimate": dead, "autovacuums": av,
			"heap_blks_read": heapR, "heap_blks_hit": heapH, "idx_blks_read": idxR, "idx_blks_hit": idxH, "toast_blks_read": toastR, "toast_blks_hit": toastH}
	} else {
		out["catalog_entries_error"] = err.Error()
	}
	var reads, writes, extends, hits, evictions int64
	if err := conn.QueryRow(ctx, "SELECT coalesce(sum(reads), 0)::bigint, coalesce(sum(writes), 0)::bigint, coalesce(sum(extends), 0)::bigint, coalesce(sum(hits), 0)::bigint, coalesce(sum(evictions), 0)::bigint FROM pg_stat_io WHERE backend_type = 'client backend' AND object = 'relation'").
		Scan(&reads, &writes, &extends, &hits, &evictions); err == nil {
		out["client_relation_io"] = map[string]int64{"reads": reads, "writes": writes, "extends": extends, "hits": hits, "evictions": evictions}
	}
	// These are cluster-wide, asynchronously published counters. Preserve
	// reset timestamps; consumers must not subtract samples across a reset.
	for _, kind := range []string{"checkpointer", "wal", "bgwriter"} {
		value, err := readPGCumulative(ctx, conn, kind)
		if err != nil {
			out[kind+"_error"] = err.Error()
		} else {
			out[kind] = value
		}
	}
	out["cumulative_note"] = "cluster-wide asynchronously published counters; compare only within the same cluster and stats_reset epoch; zero I/O times are not latency measurements when timing is disabled"
	return out
}

// pgStats reads the catalog database's size, configuration and table
// sizes, and its rows by bucket: a scan of the whole catalog, so it runs
// only after a case's drain.
func (b *bench) pgStats() map[string]any {
	conn, err := b.pgConn(b.env.PG.OwnerDSN)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer conn.Close(context.Background())
	ctx := context.Background()
	out := map[string]any{}
	profile, profileErr := pgtest.ResourceProfile()
	if profileErr != nil {
		out["requested_resource_profile_error"] = profileErr.Error()
	} else {
		out["requested_resource_profile"] = profile
	}
	var version string
	var dbSize int64
	conn.QueryRow(ctx, "SELECT version(), pg_database_size(current_database())").Scan(&version, &dbSize)
	out["version"], out["database_bytes"] = version, dbSize
	var relationKind, partitionKey string
	var leaves int
	err = conn.QueryRow(ctx, `WITH RECURSIVE data_relations(oid) AS (SELECT to_regclass(format('%I.catalog_entries',$1::text))::oid UNION ALL SELECT i.inhrelid FROM pg_inherits i JOIN data_relations d ON i.inhparent=d.oid)
        SELECT root.relkind::text,CASE WHEN root.relkind='p' THEN pg_get_partkeydef(root.oid) ELSE '' END,(SELECT count(*) FROM data_relations d JOIN pg_class leaf ON leaf.oid=d.oid WHERE leaf.relkind='r') FROM pg_class root WHERE root.oid=to_regclass(format('%I.catalog_entries',$1::text))`, b.schema).Scan(&relationKind, &partitionKey, &leaves)
	if err != nil {
		out["layout_error"] = err.Error()
	} else {
		out["layout"] = map[string]any{"relation_kind": relationKind, "partition_key": partitionKey, "data_relations": leaves}
		var nativeLeaves int
		nativeErr := conn.QueryRow(ctx, "SELECT count(*) FROM pg_inherits WHERE inhparent=to_regclass(format('%I.catalog_group_entries',$1::text))", b.schema).Scan(&nativeLeaves)
		out["native_group_partitions"] = nativeLeaves
		if nativeErr != nil {
			out["native_group_layout_error"] = nativeErr.Error()
		}
	}
	settings, details, settingsErr := readPGSettings(ctx, conn)
	out["settings"], out["settings_detail"], out["settings_complete"] = settings, details, settingsErr == nil
	if settingsErr != nil {
		out["settings_error"] = settingsErr.Error()
	}
	out["settings_note"] = "display is value * implicit unit; settings_detail preserves the separate raw fields (e.g.16384 * 8kB is128MiB)"
	var tables []map[string]any
	rows, err := conn.Query(ctx, "SELECT s.schemaname||'.'||s.relname, pg_total_relation_size(s.relid), pg_relation_size(s.relid), pg_indexes_size(s.relid), s.n_live_tup, s.n_dead_tup FROM pg_stat_user_tables s ORDER BY 2 DESC LIMIT 6")
	if err == nil {
		for rows.Next() {
			var name string
			var total, heap, idx, live, dead int64
			rows.Scan(&name, &total, &heap, &idx, &live, &dead)
			tables = append(tables, map[string]any{"table": name, "total_bytes": total, "heap_bytes": heap, "index_bytes": idx, "live_tuples_estimate": live, "dead_tuples_estimate": dead})
		}
		rows.Close()
	}
	out["tables"] = tables
	// Include every namespace, including key-only indexes. The earlier top40
	// list could not establish a whole-catalog logical footprint.
	out["rows_by_bucket_started_at"] = time.Now().UTC()
	purposes, err := readBucketFootprint(ctx, conn, b.schema)
	out["rows_by_bucket_finished_at"] = time.Now().UTC()
	out["rows_by_bucket_note"] = "one statement snapshot; physical sizes were observed separately"
	out["rows_by_bucket_complete"] = err == nil
	if err != nil {
		out["rows_by_bucket_error"] = err.Error()
	}
	out["rows_by_bucket"] = purposes

	return out
}

func (b *bench) dbSize() (int64, error) {
	conn, err := b.pgConn(b.env.PG.OwnerDSN)
	if err != nil {
		return 0, err
	}
	defer conn.Close(context.Background())
	var n int64
	err = conn.QueryRow(context.Background(), "SELECT pg_database_size(current_database())").Scan(&n)
	return n, err
}

// procIO sums /proc/<pid>/io over the PostgreSQL server's live processes
// (Linux only; nil elsewhere).
func (b *bench) procIO() map[string]uint64 {
	if runtime.GOOS != "linux" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(b.env.PGServer.Dir, "postmaster.pid"))
	if err != nil {
		return nil
	}
	root := strings.TrimSpace(strings.SplitN(string(raw), "\n", 2)[0])
	pids := []string{root}
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		stat, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		// pid (comm) state ppid ...: the comm may hold spaces.
		s := string(stat)
		if i := strings.LastIndexByte(s, ')'); i > 0 {
			if f := strings.Fields(s[i+1:]); len(f) > 1 && f[1] == root {
				pids = append(pids, e.Name())
			}
		}
	}
	out := map[string]uint64{}
	for _, pid := range pids {
		raw, err := os.ReadFile(filepath.Join("/proc", pid, "io"))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			k, v, ok := strings.Cut(line, ": ")
			if !ok {
				continue
			}
			if n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64); err == nil && (k == "read_bytes" || k == "write_bytes" || k == "rchar" || k == "wchar") {
				out[k] += n
			}
		}
	}
	return out
}

// sampleWriter samples the catalog writer's backend 20 times a second
// until stop. The writer is identified exactly: the client backend
// holding catalog_owner's row-share lock, which only the writer's
// ownership check (SELECT ... FOR SHARE) takes, from that check to its
// commit. The time from BEGIN to that check is not covered. Samples with
// no match or several are counted, never classified. PostgreSQL's states
// are reported as such: "idle in transaction" is the backend between
// commands, waiting for its client; "active" with no wait event is not a
// CPU measurement, only the absence of a reported wait.
func (b *bench) sampleWriter(stop <-chan struct{}) map[string]any {
	return b.sampleWriterWindow(stop, 3601)
}
func (b *bench) sampleWriterWindow(stop <-chan struct{}, maxIntervals int) map[string]any {
	timeline := writerTimeline{start: time.Now().UTC(), width: b.cfg.Timeline, maxIntervals: maxIntervals}
	// Only a superuser sees another role's activity.
	conn, err := b.pgConn(b.env.PGServer.SuperDSN(b.env.PG.Name))
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer conn.Close(context.Background())
	counts := map[string]int{}
	queryClasses := map[string]int{}
	pids := map[int32]bool{}
	samples, none, multiple, failed := 0, 0, 0, 0
	predicateSamples, predicateFailed, relationSamples, rootRelationSamples, counterRelationSamples := 0, 0, 0, 0, 0
	predicateMax := map[string]int{}
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	q := `SELECT a.pid, coalesce(a.state, ''), coalesce(a.wait_event_type || ':' || a.wait_event, ''), coalesce(a.query, '')
		FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
		WHERE l.locktype = 'relation' AND l.relation = $1::regclass AND l.mode = 'RowShareLock' AND l.granted AND a.backend_type = 'client backend'`
	owner := pgx.Identifier{b.schema, "catalog_owner"}.Sanitize()
	for {
		select {
		case <-stop:
			ps := make([]int32, 0, len(pids))
			for p := range pids {
				ps = append(ps, p)
			}
			sort.Slice(ps, func(i, j int) bool { return ps[i] < ps[j] })
			return map[string]any{"samples": samples, "no_writer_transaction": none, "multiple_matches_unclassified": multiple, "failed_samples": failed,
				"query_class_timeline": timeline.result(), "timeline_overflow_samples": timeline.overflow,
				"writer_pids": ps, "writer_states": counts, "writer_query_classes": queryClasses,
				"predicate_samples": predicateSamples, "predicate_failed_samples": predicateFailed, "catalog_relation_predicate_samples": relationSamples, "catalog_root_relation_predicate_samples": rootRelationSamples, "counter_relation_predicate_samples": counterRelationSamples, "predicate_locks_max": predicateMax,
				"note": "the writer is the client backend holding catalog_owner's RowShareLock (its ownership check to its commit); BEGIN to that check is not covered"}
		case <-tick.C:
		}
		rows, err := conn.Query(context.Background(), q, owner)
		if err != nil {
			failed++
			timeline.add(time.Now().UTC(), "", "", 0, true)
			continue
		}
		type row struct {
			pid               int32
			state, wait, verb string
		}
		var got []row
		scanFailed := false
		for rows.Next() {
			var r row
			if rows.Scan(&r.pid, &r.state, &r.wait, &r.verb) == nil {
				got = append(got, r)
			} else {
				scanFailed = true
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil || scanFailed {
			failed++
			timeline.add(time.Now().UTC(), "", "", 0, true)
			continue
		}
		samples++
		if samples%20 == 0 {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			locks, err := readPredicateLocks(ctx, conn, b.schema)
			cancel()
			if err != nil {
				predicateFailed++
			} else {
				predicateSamples++
				if locks["catalog_entries/relation"] > 0 {
					relationSamples++
				}
				if locks["catalog_entries/root_relation"] > 0 {
					rootRelationSamples++
				}
				if locks["catalog_counters/relation"] > 0 {
					counterRelationSamples++
				}
				for k, n := range locks {
					predicateMax[k] = max(predicateMax[k], n)
				}
			}
		}
		switch len(got) {
		case 0:
			none++
			timeline.add(time.Now().UTC(), "", "", 0, false)
		case 1:
			r := got[0]
			pids[r.pid] = true
			queryClasses[writerQueryClass(r.verb)]++
			timeline.add(time.Now().UTC(), writerQueryClass(r.verb), r.state+"/"+r.wait, 1, false)
			verb := strings.ToUpper(strings.SplitN(strings.TrimSpace(r.verb), " ", 2)[0])
			switch {
			case r.state == "idle in transaction":
				counts["between commands, waiting for the client (after "+verb+")"]++
			case r.state == "active" && r.wait == "":
				counts["active, no wait event reported: "+verb]++
			case r.state == "active":
				counts["active, waiting on "+r.wait+": "+verb]++
			default:
				counts[r.state+": "+verb]++
			}
		default:
			multiple++
			timeline.add(time.Now().UTC(), "", "", len(got), false)
		}
	}
}

// Return fixed diagnostic labels only. Never persist SQL, bind values or
// evidence in activity samples. Unrecognized statements remain unclassified.
func writerQueryClass(q string) string {
	q = strings.ToLower(q)
	switch {
	case strings.HasPrefix(q, "/* sentry:group_multi_native */"):
		return "group.multi_native"
	case strings.HasPrefix(q, "/* sentry:group_multi_overlay */"):
		return "group.multi_overlay"
	case strings.Contains(q, ".catalog_group_entries"):
		switch {
		case strings.HasPrefix(q, "insert"):
			return "group.write"
		case strings.HasPrefix(q, "delete"):
			return "group.delete"
		case strings.Contains(q, "order by e.key"):
			return "group.scan"
		case exactSQLParameter(q, "where slot=$1"):
			return "group.scoped_lookup"
		case strings.Contains(q, "e.key=any") || strings.Contains(q, "e.key=$"):
			return "group.lookup"
		default:
			return "group.other"
		}
	case strings.Contains(q, ".catalog_group_allocation"):
		return "group.capacity"
	case strings.Contains(q, ".catalog_groups"):
		return "group.registry"
	case strings.Contains(q, ".catalog_entries"):
		if strings.HasPrefix(q, "select") {
			if strings.Contains(q, "order by") {
				return "legacy.scan"
			}
			return "legacy.lookup"
		}
		return "legacy.write"
	case strings.Contains(q, ".catalog_counters"):
		return "counter"
	case strings.Contains(q, ".catalog_owner"):
		return "owner"
	case strings.HasPrefix(q, "commit"):
		return "commit"
	case strings.HasPrefix(q, "begin"):
		return "begin"
	default:
		return "other"
	}
}

// Match a generated placeholder without conflating $1 with $12 or $15.
func exactSQLParameter(q, needle string) bool {
	for {
		at := strings.Index(q, needle)
		if at < 0 {
			return false
		}
		end := at + len(needle)
		if end == len(q) || q[end] < '0' || q[end] > '9' {
			return true
		}
		q = q[end:]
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

// protectionBudget reads the protected-evidence budget in use right now.
func (b *bench) protectionBudget() map[string]any {
	var st store.GroupProtectionStatus
	var ok bool
	err := b.env.Store().View(func(tx *store.Tx) error {
		var err error
		st, ok, err = tx.GroupProtectionUsage()
		return err
	})
	out := map[string]any{"at": time.Now().UTC(), "configured": ok, "records": st.Records, "max_records": st.MaxRecords, "reserved_bytes": st.ReservedBytes, "max_bytes": st.MaxBytes}
	if err != nil {
		out["error"] = err.Error()
	}
	return out
}
