package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/producerhistory"
	"github.com/drost-ai/sentry/internal/sensor/follow"
	"github.com/drost-ai/sentry/internal/sensor/kube"
	"github.com/drost-ai/sentry/internal/sensor/spool"
	"github.com/drost-ai/sentry/internal/sensor/tetragon"
	"github.com/drost-ai/sentry/internal/version"
)

type target struct {
	cfg      TargetConfig
	producer string
	// client holds the target's sensor credential; an enrolling agent
	// replaces it when it enrolls again.
	client atomic.Pointer[apiclient.Client]
	ns     map[string]bool
	planes map[string]bool
	wake   chan struct{}
}

// planeStats is the agent's node-wide account of one plane.
type planeStats struct {
	events    uint64
	uncertain bool // losses of unknown extent occurred
	lastEvent time.Time
	probeAt   time.Time
	lastLoss  time.Time
}

// Agent is a running node sensor agent.
type Agent struct {
	cfg   *Config
	log   *slog.Logger
	clock func() time.Time

	transport  http.RoundTripper
	enrollMu   sync.Mutex
	enrolledAt time.Time

	kc          *kube.Client
	inv         *kube.Inventory
	sp          *spool.Spool
	observation *sensorObservation

	nodeUID, nodeName, bootID, cluster, policyRev string
	targets                                       []*target
	counterEpoch                                  string

	mu            sync.Mutex
	stats         map[string]*planeStats
	collector     LossSample              // last collector loss sample
	collectorBase LossSample              // first sample in this counter epoch
	collectorSeen time.Time               // when the collector was last sampled
	collectorLost map[string]uint64       // since the agent's counter epoch, by plane ("" every plane)
	policyDown    map[string]policyOutage // plane -> its observation policy is not loaded
	// unassociated accumulates events the collector could not associate
	// with a pod since unassociatedSince ("process", "kprobe").
	unassociated      map[string]uint64
	unassociatedSince time.Time
	synced            bool
	inventoryState    string
	inventoryWhy      string
	sourceState       map[string]string // plane -> source state
	sourceWhy         map[string]string
	probeNonce        string
	probePort         int
	selfPodUID        string // the agent's own pod (downward API), for the log probe
	sockOwners        map[string]*sockOwner
	sockOrder         []string
	unjoinedStates    uint64 // state changes whose socket owner was not observed
	gaps              []gapNote
}

// policyOutage is an observation policy found not loaded on the node.
type policyOutage struct {
	policy, state, why string
	since              time.Time
}

type gapNote struct {
	// target limits the gap to one target (empty: every target with the
	// plane, for losses of the shared source).
	target                string
	plane, reason, detail string
	first, last           time.Time
	count                 int64
	known                 bool
	// notice is the spool notice (spool.Notice.Key) this gap states; the
	// commit that seals the gap acknowledges it.
	notice string
}

// New prepares an agent: it resolves the node and the cluster
// incarnation, opens the spool and builds the per-target platform clients.
func New(ctx context.Context, cfg *Config, kc *kube.Client, log *slog.Logger) (*Agent, error) {
	observing := cfg.Activation == ActivationObserving
	statusLog := log
	if observing {
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
		// The shared source paths can log source-provided diagnostics.
		log = slog.New(slog.DiscardHandler)
	}
	a := &Agent{cfg: cfg, log: log, clock: time.Now, kc: kc, inv: kube.NewInventory(), stats: map[string]*planeStats{},
		sourceState: map[string]string{}, sourceWhy: map[string]string{}, counterEpoch: contract.NewEpoch()[:16], probeNonce: contract.NewEpoch()[:12]}
	for _, p := range contract.SensorPlanes {
		a.stats[p] = &planeStats{}
	}
	if cfg.Scope != ScopeCluster {
		if uid := os.Getenv("POD_UID"); contract.ValidKubeUID(uid) {
			a.selfPodUID = uid
		}
		var node kube.Node
		if err := kc.Get(ctx, "/api/v1/nodes/"+cfg.NodeName, &node); err != nil {
			if observing {
				return nil, errors.New("observing sensor could not read node identity")
			}
			return nil, fmt.Errorf("node %s: %w", cfg.NodeName, err)
		}
		if !contract.ValidKubeUID(node.Metadata.UID) {
			if observing {
				return nil, errors.New("observing sensor received an invalid node identity")
			}
			return nil, fmt.Errorf("node UID %q is not a UID", node.Metadata.UID)
		}
		a.nodeUID, a.nodeName, a.bootID = node.Metadata.UID, node.Metadata.Name, strings.ToLower(node.Status.NodeInfo.BootID)
		if !contract.ValidKubeUID(a.bootID) {
			a.bootID = ""
		}
	}
	cluster, _, err := kc.ClusterIncarnation(ctx)
	if err != nil {
		if observing {
			return nil, errors.New("observing sensor could not verify cluster identity")
		}
		return nil, fmt.Errorf("cluster incarnation: %w", err)
	}
	a.cluster = cluster
	if a.policyRev, err = cfg.PolicyRevision(); err != nil {
		if observing {
			return nil, errors.New("observing sensor could not read configured observation policies")
		}
		return nil, err
	}
	producers := map[string]string{}
	if !observing {
		if a.transport, err = platformTransport(cfg.PlatformCAFile); err != nil {
			return nil, err
		}
	}
	for _, tc := range cfg.Targets {
		t := &target{cfg: tc, producer: expand(tc.Producer, a.nodeUID, a.cluster), ns: map[string]bool{}, planes: map[string]bool{}, wake: make(chan struct{}, 1)}
		if !contract.ValidName(t.producer) {
			return nil, fmt.Errorf("target %s: producer %q is not a name", tc.Target, t.producer)
		}
		if !observing && cfg.Enrollment == nil {
			tok, err := os.ReadFile(expand(tc.TokenFile, a.nodeUID, a.cluster))
			if err != nil {
				return nil, fmt.Errorf("target %s sensor credential: %w", tc.Target, err)
			}
			t.client.Store(apiclient.New(strings.TrimSuffix(cfg.PlatformURL, "/"), strings.TrimSpace(string(tok)), a.transport))
		}
		for _, ns := range tc.Namespaces {
			t.ns[ns] = true
		}
		for _, p := range tc.Planes {
			t.planes[p] = true
		}
		producers[tc.Target] = t.producer
		a.targets = append(a.targets, t)
	}
	if observing {
		a.observation, err = openSensorObservation(a, statusLog)
		if err != nil {
			return nil, err
		}
		return a, nil
	}
	maxBytes := cfg.SpoolMaxBytes
	if maxBytes <= 0 {
		maxBytes = 1 << 30
	}
	if a.sp, err = spool.Open(spool.Options{Dir: filepath.Join(cfg.StateDir, "spool"), KeyFile: cfg.SpoolKeyFile, Installation: cfg.Installation, Producers: producers, MaxBytes: maxBytes}); err != nil {
		return nil, err
	}
	// Records sealed under a target's previous producer (its planes
	// changed, or the installation was reinstalled) or a replaced spool key
	// cannot be delivered: the spool quarantined them and kept a notice of
	// each loss, stated here until a heartbeat's commit acknowledges it.
	now := a.clock()
	for _, n := range a.sp.Notices() {
		a.noteNotice(n, now)
	}
	return a, nil
}

// noteNotice states a loss the spool recorded (records it quarantined,
// sealed under a producer or a key the node no longer uses) as gaps of
// known count on the notice's target, tagged with the notice so that the
// commit sealing them acknowledges it; until then the notice survives
// restarts. Records of a plane the target no longer reports are stated on
// a plane it does, naming theirs. Unattributed source events (target "")
// are stated on every target, their count there unknown. A notice of a
// target this agent no longer serves is kept for the operator.
func (a *Agent) noteNotice(n spool.Notice, now time.Time) {
	why := n.Reason
	if n.Producer != "" {
		why += " (producer " + n.Producer + ", epoch " + n.Epoch + ")"
	}
	// The loss began when the records were quarantined, by a clock that
	// may have been ahead of this one.
	first := n.At
	if now.Before(first) {
		first = now
	}
	stated := false
	for _, t := range a.targets {
		if n.Target != "" && t.cfg.Target != n.Target {
			continue
		}
		fallback := ""
		for _, p := range contract.SensorPlanes {
			if t.planes[p] {
				fallback = p
				break
			}
		}
		if def := contract.PlaneProcess; a.cfg.Scope == ScopeCluster {
			if t.planes[contract.PlaneAudit] {
				fallback = contract.PlaneAudit
			}
		} else if t.planes[def] {
			fallback = def
		}
		if fallback == "" {
			continue
		}
		if n.Target == "" {
			a.mu.Lock()
			a.gaps = append(a.gaps, gapNote{target: t.cfg.Target, plane: fallback, reason: contract.GapExportLoss, first: first, last: now, count: 0, known: false, notice: n.Key,
				detail: fmt.Sprintf("%d source events awaiting attribution were quarantined unread, their targets unknown: %s", n.Total(), why)})
			a.stats[fallback].uncertain = true
			a.mu.Unlock()
			continue
		}
		for plane, count := range n.ByPlane {
			stated, detail := plane, fmt.Sprintf("%d records quarantined, not delivered: %s", count, why)
			if plane == "" || !t.planes[plane] {
				stated = fallback
				if plane != "" {
					detail = fmt.Sprintf("%d records of the %s plane, which this source no longer reports, quarantined, not delivered: %s", count, plane, why)
				}
			}
			a.mu.Lock()
			a.gaps = append(a.gaps, gapNote{target: t.cfg.Target, plane: stated, reason: contract.GapExportLoss, first: first, last: now, count: count, known: true, notice: n.Key, detail: detail})
			a.stats[stated].lastLoss = now
			a.mu.Unlock()
		}
		stated = true
		a.log.Warn("sensor records quarantined by the spool stated as a loss", "target", t.cfg.Target, "notice", n.Key, "records", n.Total())
	}
	if !stated {
		a.log.Warn("sensor records quarantined by the spool for a target this node no longer serves: the notice is kept", "target", n.Target, "notice", n.Key, "records", n.Total())
	}
}

func platformTransport(caFile string) (http.RoundTripper, error) {
	tr := &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 4, IdleConnTimeout: 90 * time.Second, ResponseHeaderTimeout: 60 * time.Second}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("platform CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("platform CA file holds no certificate")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return tr, nil
}

// Close releases the spool.
func (a *Agent) Close() error {
	if a.observation != nil {
		return a.observation.close()
	}
	return a.sp.Close()
}

// Identity describes the node the agent runs on (none in cluster scope).
func (a *Agent) Identity() (nodeUID, cluster, bootID string) { return a.nodeUID, a.cluster, a.bootID }

// Run runs the agent until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	if a.observation != nil {
		return a.runObserving(ctx)
	}
	if a.cfg.Enrollment != nil {
		if err := a.enroll(ctx); err != nil {
			return err
		}
	}
	for _, t := range a.targets {
		if err := a.registerEpoch(ctx, t); err != nil {
			return err
		}
	}
	var wg sync.WaitGroup
	run := func(fn func(context.Context)) {
		wg.Add(1)
		go func() { defer wg.Done(); fn(ctx) }()
	}
	if a.cfg.Scope != ScopeCluster {
		run(a.inventoryWatcher().Run)
	}
	run(a.fanOut)
	for _, t := range a.targets {
		t := t
		run(func(ctx context.Context) { a.deliver(ctx, t) })
		worker := &producerhistory.Worker{Client: func() *apiclient.Client { return t.client.Load() }, Prefix: "/v1/sensor-producer", Installation: a.cfg.Installation, Log: a.log,
			Local: producerhistory.Local{Epoch: func() string { return a.sp.Epoch(t.cfg.Target) },
				Prepare: func(r contract.ProducerState) (*contract.ProducerSettlement, error) {
					return a.sp.PrepareSettlement(t.cfg.Target, r)
				},
				Refine: func(r contract.ProducerSettlement, m []producerhistory.Missing) error {
					return a.sp.RefineSettlement(t.cfg.Target, r, m)
				},
				Confirm: func(r contract.ProducerSettlement, v contract.SettlementReceipt) error {
					return a.sp.ConfirmSettlement(t.cfg.Target, r, v)
				},
				Rebase: func(r contract.ProducerSettlement) error { return a.sp.RebaseSettlement(t.cfg.Target, r) }}}
		run(worker.Run)

	}
	run(a.heartbeats)
	if a.cfg.Tetragon != nil {
		run(a.followTetragon)
		run(a.resolvePending)
		run(a.scrapeCollector)
		run(a.probes)
	}
	if a.cfg.CRI != nil {
		run(a.followCRI)
	}
	if a.cfg.Audit != nil {
		if a.cfg.Audit.CloudWatch != nil {
			run(a.followCloudWatch)
		} else {
			run(a.followAudit)
		}
		run(a.auditProbes)
	}
	wg.Wait()
	return nil
}

func (a *Agent) inventoryWatcher() *kube.Watcher {
	return &kube.Watcher{Client: a.kc, Node: a.nodeName, Inv: a.inv, Clock: a.clock,
		OnRevision: a.onInventory, OnGap: a.onInventoryGap, OnSynced: func() { a.mu.Lock(); a.synced, a.inventoryState = true, contract.SourceAvailable; a.mu.Unlock() }}
}

func (a *Agent) runObserving(ctx context.Context) error {
	var wg sync.WaitGroup
	run := func(fn func(context.Context)) { wg.Go(func() { fn(ctx) }) }
	run(a.observation.heartbeat)
	if a.cfg.Scope != ScopeCluster {
		watcher := a.inventoryWatcher()
		watcher.SkipSnapshotRevisions = true
		watcher.OnSynced = nil
		watcher.OnWatchState = a.observeInventoryState
		run(watcher.Run)
	}
	if a.cfg.Tetragon != nil {
		run(a.followTetragon)
		run(a.scrapeCollector)
	}
	if a.cfg.CRI != nil {
		run(a.followCRI)
	}
	if a.cfg.Audit != nil {
		if a.cfg.Audit.CloudWatch != nil {
			run(a.followCloudWatch)
		} else {
			run(a.followAudit)
		}
	}
	wg.Wait()
	return nil
}

func (a *Agent) registerEpoch(ctx context.Context, t *target) error {
	epoch := a.sp.Epoch(t.cfg.Target)
	for {
		var out contract.ProducerEpoch
		err := t.client.Load().Do(ctx, "POST", "/v1/sensor-producer/epochs", contract.ProducerEpochRequest{Epoch: epoch}, &out)
		if err == nil {
			return nil
		}
		if refusedCredential(err) && a.cfg.Enrollment != nil {
			a.reenroll(ctx)
			continue
		}
		var apiErr *apiclient.Error
		if errors.As(err, &apiErr) && apiErr.Status < 500 && apiErr.Status != http.StatusTooManyRequests {
			return fmt.Errorf("target %s: registering the sensor epoch was refused: %w", t.cfg.Target, err)
		}
		a.log.Warn("sensor epoch registration failed; retrying", "target", t.cfg.Target, "error", err.Error())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// targetsFor returns the targets a namespace's workloads belong to.
func (a *Agent) targetsFor(namespace, plane string) []*target {
	var out []*target
	for _, t := range a.targets {
		if t.ns[namespace] && t.planes[plane] {
			out = append(out, t)
		}
	}
	return out
}

func (a *Agent) base(t *target, kind string, observed time.Time, occurred *time.Time, clock string) *contract.SensorRecord {
	r := &contract.SensorRecord{
		Identity:     contract.EvidenceIdentity{Target: t.cfg.Target},
		Kind:         kind,
		Source:       contract.SensorSourceInfo{Collector: "sentry-sensor", CollectorVersion: version.Version, PolicyRevision: a.policyRev},
		Scope:        contract.SensorScope{Cluster: a.cluster, NodeUID: a.nodeUID, NodeName: a.nodeName, BootID: a.bootID},
		Times:        contract.SensorTimes{OccurredAt: occurred, OccurredClock: clock, ObservedAt: observed.UTC()},
		Completeness: contract.Completeness{Status: contract.CompletenessComplete},
	}
	if occurred == nil {
		r.Times.OccurredClock = contract.ClockUnknown
	}
	return r
}

// gapRecords turns the gaps noted since the last call into one record per
// target bound to the plane. It also returns the notes (for a failed
// commit to note again) and the spool notices the records state.
func (a *Agent) gapRecords(now time.Time) ([]*contract.SensorRecord, []gapNote, []string) {
	a.mu.Lock()
	notes := a.gaps
	a.gaps = nil
	a.mu.Unlock()
	var out []*contract.SensorRecord
	acks := map[string]bool{}
	for _, g := range notes {
		for _, t := range a.targets {
			if !t.planes[g.plane] || (g.target != "" && g.target != t.cfg.Target) {
				continue
			}
			r := a.base(t, contract.SensorGap, now, nil, contract.ClockUnknown)
			r.Source.NativeID = fmt.Sprintf("gap:%s:%s:%d", g.plane, g.reason, g.first.UnixNano())
			detail := g.detail
			if len(detail) > 256 {
				detail = detail[:256]
			}
			r.Gap = &contract.SensorGapInfo{Plane: g.plane, Reason: g.reason, FirstAt: g.first.UTC(), LastAt: g.last.UTC(), Count: g.count, CountKnown: g.known, Detail: detail}
			out = append(out, r)
			if g.notice != "" {
				// A notice is acknowledged only with every gap record that
				// states it: one failing the schema is not sealed, and the
				// notice stays for the next start.
				ok, seen := acks[g.notice]
				acks[g.notice] = a.schemaCheck(r) == nil && (ok || !seen)
			}
		}
	}
	keys := make([]string, 0, len(acks))
	for k, ok := range acks {
		if ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return out, notes, keys
}

func (a *Agent) noteGap(plane, reason string, first, last time.Time, count int64, known bool, detail string) {
	a.noteTargetGap("", plane, reason, first, last, count, known, detail)
}

// noteTargetGap records a loss of one target's records (target empty:
// every target with the plane).
func (a *Agent) noteTargetGap(target, plane, reason string, first, last time.Time, count int64, known bool, detail string) {
	if a.observation != nil {
		a.observation.gap(target, plane)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if last.Before(first) {
		last = first
	}
	a.gaps = append(a.gaps, gapNote{target: target, plane: plane, reason: reason, first: first, last: last, count: count, known: known, detail: detail})
	st := a.stats[plane]
	if !known {
		st.uncertain = true
	}
	st.lastLoss = last
}

// schemaCheck applies the platform's own decoding (the published
// sensor-record schema and its semantic checks) to a record before it is
// sealed, with the identity the spool would give it.
func (a *Agent) schemaCheck(r *contract.SensorRecord) error {
	c := *r
	c.Format = contract.FormatSensorRecord
	c.Identity = contract.EvidenceIdentity{Installation: a.cfg.Installation, Target: r.Identity.Target, Producer: "schema-check", Epoch: "0123456789abcdefgh", Sequence: 1}
	if c.Times.SealedAt.IsZero() {
		c.Times.SealedAt = c.Times.ObservedAt
	}
	data, err := json.Marshal(&c)
	if err != nil {
		return err
	}
	var back contract.SensorRecord
	return contract.DecodeBytes(data, &back)
}

// keepValid drops records the platform would always refuse (a mapping bug,
// not a transport fault): each is stated as a parser-loss gap of its plane
// and logged, instead of being sealed and rejected for good after
// delivery.
func (a *Agent) keepValid(recs []*contract.SensorRecord) []*contract.SensorRecord {
	kept := recs[:0:0]
	for _, r := range recs {
		err := a.schemaCheck(r)
		if err == nil {
			kept = append(kept, r)
			continue
		}
		detail := err.Error()
		var apiErr *contract.APIError
		if errors.As(err, &apiErr) && len(apiErr.Violations) > 0 {
			detail += " at " + apiErr.Violations[0].Path + ": " + apiErr.Violations[0].Message
		}
		a.log.Error("sensor record failed the sensor-record schema; not sealed", "kind", r.Kind, "error", detail)
		plane := r.Plane()
		if plane == "" {
			plane = contract.PlaneProcess
		}
		now := a.clock()
		a.noteGap(plane, contract.GapParserLoss, now, now, 1, true, "records that failed the sensor-record schema: "+detail)
	}
	return kept
}

// Degradations an agent states while their cause lasts: each is cleared
// when it ends (found live, KS-19: one unanswered metrics scrape during a
// collector restart left every kernel plane degraded until the agent
// restarted).
const (
	whySpoolFull          = "local spool full: source paused (backlog)"
	whyMetricsUnreachable = "collector metrics unreachable: loss unknown"
)

// endDegradation returns the planes degraded for why to available (a.mu
// held); a plane degraded for another reason since keeps that state.
func (a *Agent) endDegradation(why string) {
	for p, state := range a.sourceState {
		if state == contract.SourceDegraded && a.sourceWhy[p] == why {
			a.sourceState[p], a.sourceWhy[p] = contract.SourceAvailable, ""
		}
	}
}

// commit seals records with the spool changes, retrying while the spool is
// full (the caller's source stays unread meanwhile). Without a derivation
// (whose indices name the records) invalid records are dropped first.
func (a *Agent) commit(ctx context.Context, recs []*contract.SensorRecord, ch spool.Changes) error {
	if a.observation != nil {
		if ch.Derive != nil {
			return errors.New("observation cannot derive evidence records")
		}
		a.observation.count(a.keepValid(recs), nil)
		return nil
	}
	if ch.Derive == nil {
		recs = a.keepValid(recs)
	}
	for paused := false; ; paused = true {
		_, err := a.sp.CommitChanges(recs, ch)
		if !errors.Is(err, spool.ErrFull) {
			if err != nil {
				a.log.Error("sensor spool commit failed", "error", err.Error())
			} else if paused {
				a.mu.Lock()
				a.endDegradation(whySpoolFull)
				a.mu.Unlock()
			}
			return err
		}
		a.mu.Lock()
		for _, p := range []string{contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow, contract.PlaneLog, contract.PlaneAudit} {
			if a.sourceState[p] == contract.SourceAvailable {
				a.sourceState[p], a.sourceWhy[p] = contract.SourceDegraded, whySpoolFull
			}
		}
		a.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// onInventory turns a pod revision of a bound namespace into inventory
// records.
func (a *Agent) onInventory(rev contract.InventoryRevision) {
	targets := a.targetsFor(rev.Namespace, contract.PlaneInventory)
	if len(targets) == 0 {
		return
	}
	now := a.clock()
	var recs []*contract.SensorRecord
	for _, t := range targets {
		r := a.base(t, contract.SensorInventory, now, nil, contract.ClockUnknown)
		r.Source.Collector, r.Source.Hook = "sentry-inventory", "watch:pods"
		r.Source.NativeID = "pod:" + rev.UID + ":" + rev.ResourceVersion + ":" + rev.Change
		rv := rev
		r.Inventory = &rv
		r.Workload = &contract.WorkloadRef{Attribution: contract.AttributionObserved, Namespace: rev.Namespace, PodUID: rev.UID, PodName: rev.Name, Owner: rev.Owner}
		recs = append(recs, r)
	}
	a.mu.Lock()
	a.stats[contract.PlaneInventory].events++
	a.stats[contract.PlaneInventory].lastEvent = now
	a.mu.Unlock()
	a.commit(context.Background(), recs, spool.Changes{})
}

func (a *Agent) onInventoryGap(reason string, first, last time.Time, detail string) {
	a.noteGap(contract.PlaneInventory, reason, first, last, 0, false, detail)
	a.mu.Lock()
	if reason == contract.GapPermissionDenied {
		a.inventoryState, a.inventoryWhy = contract.SourceDenied, detail
	}
	a.mu.Unlock()
}

// fanOut wakes every target's delivery when records were sealed.
func (a *Agent) fanOut(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.sp.Changed():
			for _, t := range a.targets {
				select {
				case t.wake <- struct{}{}:
				default:
				}
			}
		}
	}
}

// deliver sends a target's sealed records in order and removes them on
// durable receipts.
func (a *Agent) deliver(ctx context.Context, t *target) {
	backoff := 200 * time.Millisecond
	batchLimit := contract.MaxSensorBatchRecords
	for ctx.Err() == nil {
		// Up to the platform's batch bounds (500 records, 16 MiB with
		// framing), one acknowledged batch at a time in sequence order.
		// After an outage the drain is bounded by the platform's commit
		// cost per record, not by the batch size (KS-15: 200- and
		// 500-record batches drained at the same rate).
		pending, err := a.sp.PendingWindow(t.cfg.Target, batchLimit, 12<<20)
		if err != nil {
			a.log.Error("sensor spool read failed", "target", t.cfg.Target, "error", err.Error())
		}
		if len(pending) == 0 {
			select {
			case <-ctx.Done():
				return
			case <-t.wake:
			case <-time.After(time.Second):
			}
			continue
		}
		batch := struct {
			Format  string            `json:"format"`
			Records []json.RawMessage `json:"records"`
		}{Format: contract.FormatSensorBatch}
		for _, p := range pending {
			batch.Records = append(batch.Records, p.Record)
		}
		var receipt contract.ProducerBatchReceipt
		if err := t.client.Load().Do(ctx, "POST", "/v1/sensor-producer/record-batches", batch, &receipt); err != nil {
			if apiclient.JournalCapacity(err) {
				batchLimit = max(1, len(pending)/2)
			}
			if refusedCredential(err) {
				a.reenroll(ctx)
			}
			a.log.Warn("sensor batch delivery failed; retrying", "target", t.cfg.Target, "records", len(pending), "error", err.Error())
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 10*time.Second)
			continue
		}
		backoff = 200 * time.Millisecond
		batchLimit = min(contract.MaxSensorBatchRecords, batchLimit+1)
		var done []uint64
		var rejected []uint64
		reason := ""
		rejectedPlane := contract.PlaneProcess
		if a.cfg.Scope == ScopeCluster {
			rejectedPlane = contract.PlaneAudit
		}
		retryEpoch := false
		for i, res := range receipt.Results {
			if i >= len(pending) {
				break
			}
			switch res.Status {
			case contract.BatchCommitted, contract.BatchDuplicate:
				done = append(done, pending[i].Seq)
			default:
				if res.Error != nil && res.Error.Details["reason"] == "epoch_unregistered" {
					retryEpoch = true
					continue
				}
				rejected = append(rejected, pending[i].Seq)
				if res.Error != nil {
					reason = string(res.Error.Code) + ": " + res.Error.Message
				}
				var rec contract.SensorRecord
				json.Unmarshal(pending[i].Record, &rec)
				if p := rec.Plane(); p != "" {
					rejectedPlane = p
				}
				a.log.Error("sensor record permanently rejected", "target", t.cfg.Target, "sequence", pending[i].Seq, "kind", rec.Kind, "reason", reason)
			}
		}
		if err := a.sp.MarkDelivered(t.cfg.Target, done); err != nil {
			a.log.Error("sensor spool update failed", "error", err.Error())
		}
		if len(rejected) > 0 {
			a.sp.MarkRejected(t.cfg.Target, rejected, reason)
			now := a.clock()
			a.noteTargetGap(t.cfg.Target, rejectedPlane, contract.GapExportLoss, now, now, int64(len(rejected)), true, "records the platform rejected: "+reason)
		}
		if retryEpoch {
			a.registerEpoch(ctx, t)
		}
	}
}

// refusedCredential reports whether the platform refused the credential
// itself (rotated by a newer enrollment or a rotation, or revoked).
func refusedCredential(err error) bool {
	var apiErr *apiclient.Error
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusUnauthorized
}

// enroll exchanges the pod's projected service-account token for the
// targets' credentials, retrying until it succeeds or ctx ends.
func (a *Agent) enroll(ctx context.Context) error {
	backoff := 2 * time.Second
	for {
		err := a.enrollOnce(ctx)
		if err == nil {
			return nil
		}
		a.log.Warn("sensor enrollment failed; retrying", "error", err.Error())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

// enrollOnce enrolls and installs the credential of every target; it
// refuses an answer for another node or one lacking a target's producer.
// The credentials stay in memory only.
func (a *Agent) enrollOnce(ctx context.Context) error {
	a.enrollMu.Lock()
	defer a.enrollMu.Unlock()
	tok, err := os.ReadFile(a.cfg.Enrollment.TokenFile)
	if err != nil {
		return fmt.Errorf("projected service-account token: %w", err)
	}
	url := strings.TrimSuffix(a.cfg.PlatformURL, "/")
	var res contract.SensorEnrollResult
	req := contract.SensorEnrollRequest{Binding: a.cfg.Enrollment.Binding, Token: strings.TrimSpace(string(tok))}
	if err := apiclient.New(url, "", a.transport).Do(ctx, "POST", "/v1/sensor-enrollment", req, &res); err != nil {
		return fmt.Errorf("enrollment through %s: %w", a.cfg.Enrollment.Binding, err)
	}
	if res.NodeUID != a.nodeUID {
		return fmt.Errorf("enrollment answered for node %s, this agent runs on %s", res.NodeUID, a.nodeUID)
	}
	tokens := map[string]string{}
	for _, c := range res.Credentials {
		tokens[c.Target+"/"+c.Producer] = c.Token
	}
	for _, t := range a.targets {
		if tokens[t.cfg.Target+"/"+t.producer] == "" {
			return fmt.Errorf("enrollment issued no credential for target %s producer %s (is the installation applied?)", t.cfg.Target, t.producer)
		}
	}
	for _, t := range a.targets {
		t.client.Store(apiclient.New(url, tokens[t.cfg.Target+"/"+t.producer], a.transport))
	}
	a.enrolledAt = a.clock()
	a.log.Info("sensor enrolled", "binding", res.Binding, "node", res.NodeName, "pod", res.PodUID, "credentials", len(res.Credentials))
	return nil
}

// reenroll enrolls again after the platform refused a credential, at most
// once every 10 seconds.
func (a *Agent) reenroll(ctx context.Context) {
	if a.cfg.Enrollment == nil {
		return
	}
	a.enrollMu.Lock()
	recent := !a.enrolledAt.IsZero() && a.clock().Sub(a.enrolledAt) < 10*time.Second
	a.enrollMu.Unlock()
	if recent {
		return
	}
	if err := a.enrollOnce(ctx); err != nil {
		a.log.Warn("sensor re-enrollment failed", "error", err.Error())
	}
}

// heartbeats states each target's planes every interval.
func (a *Agent) heartbeats(ctx context.Context) {
	tick := time.NewTicker(contract.HeartbeatInterval)
	defer tick.Stop()
	for {
		now := a.clock()
		recs, notes, acks := a.gapRecords(now)
		for _, t := range a.targets {
			recs = append(recs, a.heartbeat(t, now))
		}
		ch := spool.Changes{AckNotices: acks}
		if mark := a.collectorCursorValue(); mark != nil {
			ch.Cursors = map[string][]byte{collectorCursor: mark}
		}
		if err := a.commit(ctx, recs, ch); err != nil && ctx.Err() == nil {
			// Nothing was sealed: the gaps are noted again for the next
			// heartbeat (the spool keeps the notices meanwhile).
			a.mu.Lock()
			a.gaps = append(notes, a.gaps...)
			a.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (a *Agent) heartbeat(t *target, now time.Time) *contract.SensorRecord {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.base(t, contract.SensorHeartbeat, now, nil, contract.ClockUnknown)
	r.Source.NativeID = "heartbeat:" + a.counterEpoch + ":" + now.UTC().Format(time.RFC3339Nano)
	st := a.sp.Stats()
	hb := &contract.SensorHeartbeatInfo{IntervalSeconds: int(contract.HeartbeatInterval / time.Second), SpoolUsedBytes: st.UsedBytes, SpoolMaxBytes: st.MaxBytes}
	planes := make([]string, 0, len(t.planes))
	for p := range t.planes {
		planes = append(planes, p)
	}
	sort.Slice(planes, func(i, j int) bool {
		return slices.Index(contract.SensorPlanes, planes[i]) < slices.Index(contract.SensorPlanes, planes[j])
	})
	for _, p := range planes {
		s := a.stats[p]
		// LostTotal carries only the collector's own loss counters: losses
		// the agent established are stated by their gap records (with
		// their counts), and the platform adds both.
		ps := contract.PlaneStatus{Plane: p, CounterEpoch: a.counterEpoch, EventsTotal: s.events, LossKnown: !s.uncertain,
			BacklogRecords: int64(st.Pending[t.cfg.Target])}
		switch p {
		case contract.PlaneInventory:
			ps.State, ps.Reason = a.inventoryState, a.inventoryWhy
			if ps.State == "" {
				ps.State, ps.Reason = contract.SourceUnavailable, "inventory not yet listed"
			}
		case contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow:
			ps.State, ps.Reason = a.sourceState[p], a.sourceWhy[p]
			if d, ok := a.policyDown[p]; ok && (ps.State == contract.SourceAvailable || ps.State == contract.SourceDegraded) {
				ps.State, ps.Reason = d.state, d.why
			}
			if a.cfg.Tetragon == nil {
				ps.State, ps.Reason = contract.SourceDisabled, "no kernel collector configured"
			}
			if ps.State == "" {
				ps.State, ps.Reason = contract.SourceUnavailable, "collector export not yet read"
			}
			// Collector-side loss is node-wide: it cannot be attributed to
			// one target's workloads, so every target on the node states it.
			ps.LostTotal += a.collectorLost[""] + a.collectorLost[p]
		case contract.PlaneLog:
			ps.State, ps.Reason = a.sourceState[p], a.sourceWhy[p]
			if ps.State == "" {
				ps.State, ps.Reason = contract.SourceUnavailable, "log source not running"
			}
		case contract.PlaneAudit:
			ps.State, ps.Reason = a.sourceState[p], a.sourceWhy[p]
			if ps.State == "" {
				ps.State, ps.Reason = contract.SourceUnavailable, "audit log not yet read"
			}
		default:
			ps.State, ps.Reason = contract.SourceUnsupported, "not a node plane of this agent"
		}
		if len(ps.Reason) > 256 {
			ps.Reason = ps.Reason[:256]
		}
		if !s.lastEvent.IsZero() {
			t := s.lastEvent.UTC()
			ps.LastEventAt = &t
		}
		if !s.probeAt.IsZero() {
			t := s.probeAt.UTC()
			ps.ProbeVerifiedAt = &t
		}
		hb.Planes = append(hb.Planes, ps)
	}
	r.Heartbeat = hb
	return r
}

// lumberjackSiblings selects rotated generations named
// <stem>-<timestamp><ext>[.gz], oldest first.
func lumberjackSiblings(base string, names []string) []string {
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext) + "-"
	var out []string
	for _, n := range names {
		trimmed := strings.TrimSuffix(n, ".gz")
		if strings.HasPrefix(n, stem) && strings.HasSuffix(trimmed, ext) {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.TrimSuffix(out[i], ".gz"), strings.TrimSuffix(out[j], ".gz")
		if a == b {
			return !strings.HasSuffix(out[i], ".gz")
		}
		return a < b
	})
	return out
}

func followerOptions(path string) follow.Options {
	return follow.Options{Path: path, Siblings: lumberjackSiblings, MaxLine: 4 << 20, Grace: 2 * time.Second}
}

// followTetragon reads the export, attributes and binds events, and seals
// records with the follower checkpoint.
func (a *Agent) followTetragon(ctx context.Context) {
	const cursorName = "tetragon-export"
	var f *follow.Follower
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	for ctx.Err() == nil {
		if f == nil {
			var cp *follow.Checkpoint
			raw, cursorErr := a.readSourceCursor(cursorName)
			if cursorErr != nil {
				a.setSource(contract.SourceUnavailable, "collector checkpoint unavailable: "+cursorErr.Error())
				sleepCtx(ctx, time.Second)
				continue
			}
			if raw != nil {
				var c follow.Checkpoint
				if json.Unmarshal(raw, &c) == nil {
					cp = &c
				}
			}
			var err error
			// Without a checkpoint (first start) the live export is read
			// from its start: starting at its end would lose whatever the
			// collector wrote before the follower opened. Records keep the
			// source's own times, so earlier events read as historic.
			f, err = a.openSource(followerOptions(a.cfg.Tetragon.ExportFile), cp)
			if err != nil {
				if a.observation != nil {
					a.observeKernelFile(err)
				}
				a.setSource(contract.SourceUnavailable, "collector export unreadable: "+err.Error())
				sleepCtx(ctx, time.Second)
				f = nil
				continue
			}
			a.setSource(contract.SourceAvailable, "")
		}
		lines, cp, err := f.Read(512)
		if a.observation != nil {
			a.observeKernelFile(err)
		}
		for _, g := range f.Gaps() {
			for _, p := range []string{contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow} {
				a.noteGap(p, g.Reason, g.At, g.At, 0, false, "collector export: "+g.Detail)
			}
		}
		if err != nil {
			a.log.Error("collector export read failed", "error", err.Error())
		}
		if len(lines) == 0 {
			sleepCtx(ctx, 100*time.Millisecond)
			continue
		}
		observed := a.clock()
		recs, pending := a.mapLines(lines, observed)
		raw, _ := json.Marshal(cp)
		if err := a.commit(ctx, recs, spool.Changes{Cursors: map[string][]byte{cursorName: raw}, PendingAdd: pending}); err != nil {
			// Resume from the committed checkpoint: nothing read since is
			// lost, it is read again.
			f.Close()
			f = nil
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// checkPolicies compares the node's loaded tracing policies with the
// observation policies of the configured planes (a.mu held). A policy that
// is disabled, deleted or failed to load leaves its plane collecting
// nothing: the plane says so while it lasts, and the interval is a gap
// once the policy is loaded again.
func (a *Agent) checkPolicies(s LossSample, now time.Time) []gapNote {
	if !s.PolicyMetrics {
		return nil
	}
	if a.policyDown == nil {
		a.policyDown = map[string]policyOutage{}
	}
	var notes []gapNote
	for policy, plane := range a.cfg.Tetragon.PolicyPlanes {
		mem, listed := s.PolicyMemory[policy]
		loaded := listed && mem > 0
		down, wasDown := a.policyDown[plane]
		switch {
		case !loaded && !wasDown:
			o := policyOutage{policy: policy, since: now}
			switch {
			case listed:
				o.state, o.why = contract.SourceDisabled, "tracing policy "+policy+" is disabled on this node (its programs are detached)"
			case s.PolicyStates["error"]+s.PolicyStates["load_error"] > 0:
				o.state, o.why = contract.SourceUnavailable, "tracing policy "+policy+" is not loaded; the collector reports policies that failed to load"
			default:
				o.state, o.why = contract.SourceUnavailable, "tracing policy "+policy+" is not loaded on this node"
			}
			a.policyDown[plane] = o
			reason := contract.GapSourceUnavailable
			if o.state == contract.SourceDisabled {
				reason = contract.GapSourceDisabled
			}
			notes = append(notes, gapNote{plane: plane, reason: reason, first: now, last: now, detail: o.why + ": its events are not collected"})
		case loaded && wasDown:
			delete(a.policyDown, plane)
			reason := contract.GapSourceUnavailable
			if down.state == contract.SourceDisabled {
				reason = contract.GapSourceDisabled
			}
			notes = append(notes, gapNote{plane: plane, reason: reason, first: down.since, last: now,
				detail: "tracing policy " + policy + " was not loaded on this node: events between these times were not collected"})
		}
	}
	return notes
}

func (a *Agent) setSource(state, why string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, p := range []string{contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow} {
		a.sourceState[p], a.sourceWhy[p] = state, why
	}
}

type pendingEvent struct {
	Line     []byte    `json:"line"`
	Observed time.Time `json:"observed"`
}

// mapLines maps export lines to records for bound targets; events whose
// container is not yet known are returned as pending.
func (a *Agent) mapLines(lines []follow.Line, observed time.Time) ([]*contract.SensorRecord, map[string][]byte) {
	var recs []*contract.SensorRecord
	pending := map[string][]byte{}
	parseLost := int64(0)
	type parsed struct {
		line follow.Line
		ev   *tetragon.Event
	}
	var batch []parsed
	for _, l := range lines {
		if !l.Last {
			parseLost++ // an export line longer than the bound is not an event
			continue
		}
		ev, err := tetragon.Parse(l.Data)
		if errors.Is(err, tetragon.ErrIgnored) {
			continue
		}
		if err != nil {
			parseLost++
			continue
		}
		batch = append(batch, parsed{l, ev})
		// Owners first: the export can list a socket's first state change
		// before its connect.
		a.rememberSocket(ev)
	}
	for _, p := range batch {
		l, ev := p.line, p.ev
		if ev.Lost > 0 {
			for _, p := range []string{contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow} {
				a.noteGap(p, contract.GapExportLoss, ev.Time, ev.Time, ev.Lost, true, "collector export rate limit dropped events")
			}
			continue
		}
		stateChange := ev.Socket != nil && ev.Socket.Semantics == contract.SocketStateChange
		if a.probeEvent(ev, observed) || ev.HostProcess && !stateChange {
			continue
		}
		out, resolved, inScope := a.recordsFor(ev, observed)
		switch {
		case resolved:
			recs = append(recs, out...)
		case inScope:
			if a.observation != nil {
				a.observation.gap("", planeOf(ev.Kind))
				continue
			}
			key := fmt.Sprintf("%016x-%s", observed.UnixNano(), shortHash(l.Data))
			data, _ := json.Marshal(pendingEvent{Line: l.Data, Observed: observed})
			pending[key] = data
		}
	}
	if parseLost > 0 {
		now := a.clock()
		for _, p := range []string{contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow} {
			a.noteGap(p, contract.GapParserLoss, now, now, parseLost, true, "collector export lines that did not decode")
		}
	}
	return recs, pending
}

// recordsFor builds an event's records. resolved is false when the
// container is not (yet) known; inScope then says whether it may belong to
// a bound namespace (by the collector's own report) and must wait.
func (a *Agent) recordsFor(ev *tetragon.Event, observed time.Time) (recs []*contract.SensorRecord, resolved, inScope bool) {
	if ev.Socket != nil && ev.Socket.Semantics == contract.SocketStateChange {
		// Attributed by its socket's owner, never by the context it ran
		// in; it never waits for metadata.
		return a.joinedStateChange(ev, observed), true, true
	}
	a.rememberSocket(ev) // a connect or accept resolved after waiting
	plane := planeOf(ev.Kind)
	cl := a.inv.Resolve(ev.ContainerID, ev.ContainerPrefix)
	if cl == nil {
		if ev.Namespace != "" && len(a.targetsFor(ev.Namespace, plane)) == 0 {
			return nil, false, false
		}
		return nil, false, true
	}
	targets := a.targetsFor(cl.Namespace, plane)
	if len(targets) == 0 {
		return nil, true, false
	}
	occurred := ev.Time
	for _, t := range targets {
		r := a.base(t, ev.Kind, observed, &occurred, contract.ClockNodeRealtime)
		r.Times.OccurredIsCallEntry = ev.TimeIsCallEntry
		r.Source.Collector, r.Source.CollectorVersion, r.Source.Hook, r.Source.NativeID = "tetragon", a.cfg.Tetragon.Version, ev.Hook, ev.NativeID
		r.Workload = cl.Workload(contract.AttributionMetadata)
		r.Exec, r.Exit, r.File, r.Socket = ev.Exec, ev.Exit, ev.File, ev.Socket
		recs = append(recs, r)
	}
	a.mu.Lock()
	a.stats[plane].events++
	if observed.After(a.stats[plane].lastEvent) {
		a.stats[plane].lastEvent = observed
	}
	a.mu.Unlock()
	return recs, true, true
}

func planeOf(kind string) string {
	switch kind {
	case contract.SensorFileAccess:
		return contract.PlaneFile
	case contract.SensorSocket:
		return contract.PlaneFlow
	}
	return contract.PlaneProcess
}

// resolvePending retries waiting events against the inventory; events
// still unattributed after the wait are reported as lost attribution.
func (a *Agent) resolvePending(ctx context.Context) {
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		events, keys, err := a.sp.PendingEvents(1000)
		if err != nil {
			a.log.Error("pending events unreadable", "error", err.Error())
			continue
		}
		if len(keys) == 0 {
			continue
		}
		now := a.clock()
		var recs []*contract.SensorRecord
		var done []string
		expired := map[string]int64{}
		first := map[string]time.Time{}
		for _, k := range keys {
			var pe pendingEvent
			if json.Unmarshal(events[k], &pe) != nil {
				done = append(done, k)
				continue
			}
			ev, err := tetragon.Parse(pe.Line)
			if err != nil {
				done = append(done, k)
				continue
			}
			out, resolved, inScope := a.recordsFor(ev, pe.Observed)
			switch {
			case resolved || !inScope:
				recs = append(recs, out...)
				done = append(done, k)
			case now.Sub(pe.Observed) > a.cfg.attributionWait():
				p := planeOf(ev.Kind)
				expired[p]++
				if first[p].IsZero() || pe.Observed.Before(first[p]) {
					first[p] = pe.Observed
				}
				done = append(done, k)
			}
		}
		for p, n := range expired {
			a.noteGap(p, contract.GapAttributionExpired, first[p], now, n, true, "events whose container was not in the node inventory before the attribution wait expired")
		}
		if len(recs) == 0 && len(done) == 0 {
			continue
		}
		a.commit(ctx, recs, spool.Changes{PendingResolve: done})
	}
}

// scrapeCollector reads the collector's metrics every 5 s: its loss
// counters (a restart starts a new baseline, never read as negative loss,
// and is a gap of unknown extent), its observation policies' state, and
// the events it could not associate with a pod (found live after a
// collector restart: its export drops them silently).
func (a *Agent) scrapeCollector(ctx context.Context) {
	if a.cfg.Tetragon.MetricsURL == "" {
		return
	}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		s := readLoss(ctx, a.cfg.Tetragon.MetricsURL, a.cfg.Tetragon.PolicyPlanes)
		if a.observation != nil {
			a.mu.Lock()
			for _, plane := range []string{contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow} {
				if !s.OK || a.collector.OK && (s.ByPlane[""] > a.collector.ByPlane[""] || s.ByPlane[plane] > a.collector.ByPlane[plane]) {
					a.observation.gap("", plane)
				}
			}
			a.mu.Unlock()
		}
		for _, g := range a.observeCollector(s, a.clock()) {
			a.noteGap(g.plane, g.reason, g.first, g.last, g.count, g.known, g.detail)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// unassociatedEvery bounds how often unassociated events are stated.
const unassociatedEvery = 30 * time.Second

// collectorCursor is the spool cursor naming the collector the agent last
// saw: a restart of the collector while no agent watched it (both
// restarted together in a rollout, a collector killed while the agent was
// replaced, a node reboot) is a gap all the same.
const collectorCursor = "tetragon-collector"

type collectorMark struct {
	StartTime float64   `json:"start_time"`
	SeenAt    time.Time `json:"seen_at"`
}

// collectorCursorValue is the collector cursor as of the last sample, nil
// before one; it is committed with the heartbeats, so a restart gap and
// the cursor that ends it are sealed together.
func (a *Agent) collectorCursorValue() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.collectorBase.OK || a.collectorSeen.IsZero() {
		return nil
	}
	raw, _ := json.Marshal(collectorMark{StartTime: a.collector.StartTime, SeenAt: a.collectorSeen.UTC()})
	return raw
}

// CollectorRestart compares the collector cursor a previous agent on the
// node left (nil when there is none) with the collector sampled now (its
// process start time): when they differ, the collector restarted while no
// agent watched it, and its events from first to last are unknown.
func CollectorRestart(cursor []byte, start float64, now time.Time) (first, last time.Time, restarted bool) {
	var prev collectorMark
	if cursor == nil || json.Unmarshal(cursor, &prev) != nil || prev.SeenAt.IsZero() || prev.StartTime == start {
		return time.Time{}, time.Time{}, false
	}
	first, last = restartSpan(prev.SeenAt, start, now)
	return first, last, true
}

// restartSpan is a restart's extent: from when the previous collector was
// last seen until the new one started, or now when its start is not within
// that span.
func restartSpan(seen time.Time, start float64, now time.Time) (first, last time.Time) {
	first, last = seen, now
	if first.IsZero() || first.After(now) {
		first = now
	}
	if st := time.Unix(0, int64(start*1e9)); st.After(first) && st.Before(now) {
		last = st
	}
	return first, last
}

// restartGaps states a collector restart on the kernel planes.
func restartGaps(first, last time.Time, detail string) []gapNote {
	var notes []gapNote
	for _, p := range []string{contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow} {
		notes = append(notes, gapNote{plane: p, reason: contract.GapCollectorRestart, first: first, last: last, detail: detail})
	}
	return notes
}

// observeCollector folds one collector metrics sample into the agent's
// account and returns the gaps it establishes: a collector restart, policy
// outages and events the collector could not associate with a pod.
func (a *Agent) observeCollector(s LossSample, now time.Time) []gapNote {
	a.mu.Lock()
	defer a.mu.Unlock()
	kernel := []string{contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow}
	var notes []gapNote
	if s.OK {
		a.endDegradation(whyMetricsUnreachable)
	}
	switch {
	case !s.OK:
		for _, p := range kernel {
			if a.sourceState[p] == contract.SourceAvailable {
				a.sourceState[p], a.sourceWhy[p] = contract.SourceDegraded, whyMetricsUnreachable
			}
			a.stats[p].uncertain = true
		}
		return nil
	case a.collectorBase.OK && s.StartTime != a.collectorBase.StartTime:
		first, last := restartSpan(a.collectorSeen, s.StartTime, now)
		notes = restartGaps(first, last, "the collector restarted: events during its restart are unknown")
		a.collectorBase, a.collector, a.collectorSeen = s, s, now
	default:
		if !a.collectorBase.OK {
			a.collectorBase = s
			// The collector the node's previous agent last saw. Found live
			// (KS-19): Tetragon was killed on every node while the agents
			// were replaced, and the new agents' first samples were the
			// restarted collectors, so no restart was stated.
			var cursor []byte
			if a.sp != nil {
				var cursorErr error
				cursor, cursorErr = a.sp.ReadCursor(collectorCursor)
				if cursorErr != nil {
					notes = append(notes, restartGaps(now, now, "collector checkpoint unavailable; prior continuity is unknown")...)
				}
			}
			if first, last, ok := CollectorRestart(cursor, s.StartTime, now); ok {
				notes = restartGaps(first, last, "the collector restarted while no agent watched it: events from when it was last seen until it started again are unknown")
			}
		}
		a.collectorSeen = now
		if s.Lost > a.collector.Lost {
			lost := map[string]uint64{}
			for k, v := range s.ByPlane {
				if b := a.collectorBase.ByPlane[k]; v > b {
					lost[k] = v - b
				}
			}
			for _, p := range kernel {
				if lost[""]+lost[p] > a.collectorLost[""]+a.collectorLost[p] {
					a.stats[p].lastLoss = now
				}
			}
			a.collectorLost = lost
		}
		if a.collector.OK {
			if a.unassociated == nil {
				a.unassociated = map[string]uint64{}
			}
			for k, v := range s.Unassociated {
				if prev := a.collector.Unassociated[k]; v > prev {
					a.unassociated[k] += v - prev
				}
			}
		}
		a.collector = s
		if a.unassociatedSince.IsZero() {
			a.unassociatedSince = now
		}
		if now.Sub(a.unassociatedSince) >= unassociatedEvery {
			for plane, key := range map[string]string{contract.PlaneProcess: "process", contract.PlaneFile: "kprobe", contract.PlaneFlow: "kprobe"} {
				if n := a.unassociated[key]; n > 0 {
					notes = append(notes, gapNote{plane: plane, reason: contract.GapEnrichmentFailed, first: a.unassociatedSince, last: now,
						detail: fmt.Sprintf("the collector could not associate %d events with a pod and its export drops them: those of bound namespaces among them are missing (how many is unknown)", n)})
				}
			}
			a.unassociated, a.unassociatedSince = nil, now
		}
	}
	return append(notes, a.checkPolicies(s, now)...)
}
