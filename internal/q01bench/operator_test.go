package q01bench

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

const operatorRate = 8
const operatorConcurrency = 4

type operatorEntry struct {
	Ordinal  int       `json:"ordinal"`
	Kind     string    `json:"kind"`
	Due      time.Time `json:"due"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Error    string    `json:"error,omitempty"`
}
type protectedBody struct {
	Part   string
	Path   string
	Digest string
	Size   int64
}
type protectedEvidence struct {
	Bodies     []protectedBody
	ID         string
	Sensor     bool
	Digest     string
	Part       string
	BodyDigest string
	BodySize   int64
	// JournalSeq is the record's commit order, from the query that selected
	// it. Within each kind the held records precede the preserved ones.
	JournalSeq uint64 `json:"JournalSeq,omitempty"`
}

// protectionOrder is the timed protection lifecycle a reference run exports
// so its order can be checked from the evidence alone: every time is when
// this client received the platform's answer. The preserved records of a
// kind were committed after its held records, so their routine expiry, as
// the platform reports it, bounds when the held records' own retention ran
// out.
type protectionOrder struct {
	// PreservedRoutineExpiry is each preserved record's routine expiry
	// (custody availability expired_at), read before the first release.
	PreservedRoutineExpiry map[string]time.Time `json:"preserved_routine_expired_at"`
	PreservedCheckedAt     map[string]time.Time `json:"preserved_checked_at"`
	// HeldReads are the successful exact reads of every held record before
	// the first release; SecondOwnerReads those of the second hold's two
	// records after it.
	HeldReads              map[string]time.Time `json:"held_reads"`
	FirstReleaseRequested  time.Time            `json:"first_release_requested_at"`
	FirstReleased          time.Time            `json:"first_released_at"`
	SecondOwnerReads       map[string]time.Time `json:"second_owner_reads"`
	SecondReleaseRequested time.Time            `json:"second_release_requested_at"`
	SecondReleased         time.Time            `json:"second_released_at"`
	// ExpiredObserved is the first explicit expired or not-found answer for
	// each held record after its release.
	ExpiredObserved map[string]time.Time `json:"expired_observed_at"`
	// PreservedReads are the reads of every preserved copy after both releases.
	PreservedReads map[string]time.Time `json:"preserved_reads_after_release"`
}
type operatorExpiryState struct {
	Attempts        int                `json:"attempts"`
	LastAvailableAt *time.Time         `json:"last_available_at,omitempty"`
	LastErrorCode   contract.ErrorCode `json:"last_error_code,omitempty"`
	LastError       string             `json:"last_error,omitempty"`
	Expired         bool               `json:"expired"`
}
type operatorRun struct {
	expiryChecks            map[string]operatorExpiryState
	client                  *apiclient.Client
	bodyClient              *http.Client
	token                   string
	custodian               *apiclient.Client
	held, preserved         []protectedEvidence
	hold, second            contract.Hold
	job                     contract.PreservationJob
	incident                contract.IncidentSummary
	incidentDigest          string
	mu                      sync.Mutex
	entries                 []operatorEntry
	failure                 error
	done                    chan struct{}
	ledger                  *os.File
	cancel                  context.CancelFunc
	closeOnce               sync.Once
	expected                int
	preparedAt              time.Time
	cohortPhase             string
	grantUntil              *time.Time
	expiryCrossed           bool
	released                bool
	releasedExpired         int
	releasedBodiesExpired   int
	preservedRoutineExpired int
	// order is recorded for reference runs only.
	order *protectionOrder
	// quietFrom, when set (unix ns), is when offered input stopped: the end of
	// a finite overload's high load, after which delivery recovers quietly.
	quietFrom atomic.Int64
}

// inputQuietFrom records that offered input ends at t. From then on the
// active HTTP query reads the last 30 s of offered traffic instead of the
// last 30 s of the clock, so a quiet recovery is not mistaken for a failed
// read, and the query still has to return the latest real traffic.
func (op *operatorRun) inputQuietFrom(t time.Time) {
	if op != nil {
		op.quietFrom.Store(t.UnixNano())
	}
}

// activeQuerySince is the start of the active HTTP query's 30 s window.
func (op *operatorRun) activeQuerySince(now time.Time) time.Time {
	if q := op.quietFrom.Load(); q != 0 && now.After(time.Unix(0, q)) {
		now = time.Unix(0, q)
	}
	return now.Add(-30 * time.Second)
}

func recordDigest(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

const operatorAfterWarmup = "after_warmup"
const operatorBeforeAgedWarmup = "before_aged_warmup"

// earlyOperatorCohort reports whether the protection cohort is prepared
// before the warmup: whenever raw retention is an hour (an aged profile, or
// the reference configuration in any mode), so that the held evidence
// crosses its retention boundary inside the measured window.
func earlyOperatorCohort(cfg config) bool {
	return cfg.AgedProfile != "" || cfg.ReferenceProfile != ""
}

func operatorGrantLifetime(cfg config) time.Duration {
	if !earlyOperatorCohort(cfg) {
		return 0
	}
	seed := time.Duration(0)
	if cfg.AgedProfile == "one-hour-reserve-v1" {
		seed = time.Duration(matureSeedDurationSeconds(cfg)) * time.Second
	}
	warmup := max(cfg.Phases.Warmup, time.Duration(cfg.RetentionSeconds)*time.Second)
	if cfg.AgedProfile == "" {
		warmup = mixedWarmup(cfg)
	}
	return warmup + seed + cfg.Phases.Measure + cfg.Phases.Drain + cfg.Phases.Post + 300*time.Second
}

// mixedWarmup is how long the mixed case warms up: at least one retention
// period, so retirement is in steady state in the window. When the
// protection cohort is prepared before the warmup, at least one retention
// period, one bucket and a minute, as the aged profile requires: its
// records have then crossed their own retention before the window starts,
// so the protection check holds even in a short (fault) window.
func mixedWarmup(cfg config) time.Duration {
	retention := time.Duration(cfg.RetentionSeconds) * time.Second
	warmup := max(cfg.Phases.Warmup, retention)
	if earlyOperatorCohort(cfg) && cfg.OperatorProfile != "" {
		warmup = max(warmup, retention+time.Duration(cfg.GroupBucketSeconds)*time.Second+time.Minute)
	}
	return warmup
}

func (b *bench) prepareOperators(dir, phase string) (result *operatorRun, setupErr error) {
	if early := earlyOperatorCohort(b.cfg); early && phase != operatorBeforeAgedWarmup || !early && phase != operatorAfterWarmup {
		return nil, errors.New("operator cohort preparation phase does not match the declared retention profile")
	}
	var op *operatorRun
	began := time.Now()
	trace := operatorSetupTrace{start: began}
	var grantUntil *time.Time
	if lifetime := operatorGrantLifetime(b.cfg); lifetime > 0 {
		until := began.Add(lifetime).UTC()
		grantUntil = &until
	}
	defer func() {
		record := map[string]any{"started": began, "finished": time.Now(), "complete": setupErr == nil, "cohort_phase": phase, "grant_valid_until": grantUntil, "calls": trace.calls, "timing_scope": "complete calls including body decode; capture_set is the bounded four-worker aggregate"}
		failureDir := dir
		if setupErr != nil {
			if retained, err := operatorSetupFailureDirectory(dir); err != nil {
				record["failure_persistence_error"] = err.Error()
			} else {
				failureDir = retained
			}
			record["failure_artifact_directory"] = failureDir
			record["error"] = setupErr.Error()
			if err := b.operatorSetupFailure(dir); err != nil {
				record["failure_observer_error"] = err.Error()
			}
		}
		if op != nil {
			record["held"] = op.held
			record["preserved"] = op.preserved
			record["hold"] = op.hold
			record["second_hold"] = op.second
			record["preservation"] = op.job
			if setupErr != nil {
				op.bodyClient.CloseIdleConnections()
			}
		}
		raw, _ := json.MarshalIndent(record, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, "operator-setup.json"), raw, 0600); err != nil {
			setupErr = errors.Join(setupErr, err)
		}
		if setupErr != nil {
			if failureDir != dir {
				if err := retainOperatorSetupFailure(dir, failureDir); err != nil {
					setupErr = errors.Join(setupErr, err)
				}
			}
			if b.t != nil {
				calls, _ := json.Marshal(trace.calls)
				b.t.Logf("operator setup failure calls=%s; private diagnostic files: %s", calls, failureDir)
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin := b.env.AdminClient()
	var issued contract.IssuedCredential
	if err := trace.do(ctx, "principal_create", admin, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "q01-operator-" + filepath.Base(dir), Role: contract.RoleReader}, &issued); err != nil {
		return nil, err
	}
	constraints := contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 1, MaxImpactFraction: 0.1, OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 600, MaxPredicateConditions: 4}
	if err := trace.do(ctx, "raw_grant_create", admin, "POST", "/v1/admin/grants", contract.GrantSpec{Principal: issued.Principal.PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{contract.CapRawRead}, Constraints: constraints, ValidUntil: grantUntil}, nil); err != nil {
		return nil, err
	}
	var who contract.Whoami
	if err := trace.do(ctx, "custodian_whoami", b.custodian, "GET", "/v1/whoami", nil, &who); err != nil {
		return nil, err
	}
	if err := trace.do(ctx, "hold_grant_create", admin, "POST", "/v1/admin/grants", contract.GrantSpec{Principal: who.Principal.PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{contract.CapEvidenceHold}, Constraints: constraints, ValidUntil: grantUntil}, nil); err != nil {
		return nil, err
	}
	op = &operatorRun{cohortPhase: phase, grantUntil: grantUntil, client: apiclient.New(b.env.PlatformURL(), issued.Token, nil), token: issued.Token, custodian: b.custodian, bodyClient: &http.Client{Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 4, ResponseHeaderTimeout: 2 * time.Second}}, done: make(chan struct{})}
	if b.cfg.ReferenceProfile != "" {
		op.order = &protectionOrder{PreservedRoutineExpiry: map[string]time.Time{}, PreservedCheckedAt: map[string]time.Time{}, HeldReads: map[string]time.Time{},
			SecondOwnerReads: map[string]time.Time{}, ExpiredObserved: map[string]time.Time{}, PreservedReads: map[string]time.Time{}}
	}
	selectionAge := 5 * time.Second
	if phase == operatorBeforeAgedWarmup {
		selectionAge = time.Minute
	}
	since := time.Now().Add(-selectionAge)
	var sensor contract.SensorObservationPage
	if err := trace.do(ctx, "sensor_select", op.client, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: testenv.Target, Since: &since, Kinds: []string{contract.SensorLogFragment}, Limit: 64}, &sensor); err != nil {
		return nil, err
	}
	var selected []protectedEvidence
	for _, s := range sensor.Observations {
		if len(selected) == 32 {
			break
		}
		selected = append(selected, protectedEvidence{ID: s.EvidenceID, Sensor: true, JournalSeq: s.JournalSeq})
	}
	if len(selected) != 32 {
		return nil, fmt.Errorf("operator profile needs32 recent sensor records, got%d", len(selected))
	}
	until := time.Now()
	query := contract.ObservationQuery{Target: testenv.Target, Since: &since, Until: &until, Kinds: []string{contract.KindHTTPTransaction}, Limit: 100}
	for page := 0; page < 8 && len(selected) < 64; page++ {
		var httpPage contract.ObservationPage
		if err := trace.do(ctx, "http_select_page", op.client, "POST", "/v1/observations/query", query, &httpPage); err != nil {
			return nil, err
		}
		for _, o := range httpPage.Observations {
			if len(selected) == 64 {
				break
			}
			if o.HTTP != nil && (o.Stage == "" || o.Stage == contract.StageFinal) && o.Completeness.Status == contract.CompletenessComplete && o.HTTP.Request.Retained > 0 {
				selected = append(selected, protectedEvidence{ID: o.EvidenceID, JournalSeq: o.JournalSeq})
			}
		}
		if httpPage.Next == "" {
			break
		}
		query.After = httpPage.Next
	}
	if len(selected) != 64 {
		return nil, fmt.Errorf("operator profile needs32 recent final HTTP records, got%d", len(selected)-32)
	}
	// Within each kind, the first sixteen in commit order are held and the
	// rest preserved, so a preserved record's routine expiry bounds the held
	// records' own retention.
	for _, kind := range [][]protectedEvidence{selected[:32], selected[32:]} {
		sort.SliceStable(kind, func(i, j int) bool { return kind[i].JournalSeq < kind[j].JournalSeq })
	}
	var allIDs []string
	for _, r := range selected {
		allIDs = append(allIDs, r.ID)
	}
	if err := exactOperatorIDs(allIDs, allIDs); err != nil {
		return nil, err
	}
	var holdIDs, preserveIDs []string
	for i, record := range selected {
		if i%32 < 16 {
			holdIDs = append(holdIDs, record.ID)
			op.held = append(op.held, record)
		} else {
			preserveIDs = append(preserveIDs, record.ID)
			op.preserved = append(op.preserved, record)
		}
	}
	if err := trace.do(ctx, "first_hold_create", op.custodian, "POST", "/v1/holds", contract.HoldRequest{Target: testenv.Target, EvidenceIDs: holdIDs, Reason: "bounded capacity qualification raw hold", IdempotencyKey: "q01-hold-" + filepath.Base(dir)}, &op.hold); err != nil {
		return nil, err
	}
	if err := validateOperatorHold(op.hold, testenv.Target, holdIDs); err != nil {
		return nil, err
	}
	if err := trace.do(ctx, "second_hold_create", op.custodian, "POST", "/v1/holds", contract.HoldRequest{Target: testenv.Target, EvidenceIDs: []string{op.held[0].ID, op.held[16].ID}, Reason: "independent hold ownership", IdempotencyKey: "q01-second-hold-" + filepath.Base(dir)}, &op.second); err != nil {
		return nil, err
	}
	if op.second.HoldID == op.hold.HoldID {
		return nil, errors.New("second hold reused first hold identity")
	}
	if err := validateOperatorHold(op.second, testenv.Target, []string{op.held[0].ID, op.held[16].ID}); err != nil {
		return nil, err
	}
	if err := trace.do(ctx, "preservation_create", op.custodian, "POST", "/v1/preservation/jobs", contract.PreservationRequest{Target: testenv.Target, EvidenceIDs: preserveIDs, Reason: "bounded capacity qualification preservation", IdempotencyKey: "q01-preserve-" + filepath.Base(dir)}, &op.job); err != nil {
		return nil, err
	}
	for op.job.State == contract.PreservationRunning {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
		if err := trace.do(ctx, "preservation_poll", op.custodian, "GET", "/v1/preservation/jobs/"+op.job.JobID, nil, &op.job); err != nil {
			return nil, err
		}
	}
	if op.job.State != contract.PreservationComplete || len(op.job.Records) != 32 {
		return nil, fmt.Errorf("preservation incomplete: %+v", op.job)
	}
	if op.job.JobID == "" || op.job.Target != testenv.Target {
		return nil, errors.New("preservation identity/target missing")
	}
	var actualPreserved []string
	for _, r := range op.job.Records {
		actualPreserved = append(actualPreserved, r.EvidenceID)
		if r.State != contract.PreservedDone {
			return nil, fmt.Errorf("preservation missing outcome: %+v", r)
		}
	}
	if err := exactOperatorIDs(preserveIDs, actualPreserved); err != nil {
		return nil, err
	}
	if err := trace.call(ctx, "capture_set", func() error { return op.captureSet(ctx, b.env.PlatformURL(), op.held, op.preserved) }); err != nil {
		return nil, err
	}
	var incidents contract.IncidentList
	if err := trace.do(ctx, "incident_select", op.client, "GET", "/v1/incidents?target="+testenv.Target+"&limit=1", nil, &incidents); err != nil {
		return nil, err
	}
	if len(incidents.Incidents) == 0 {
		return nil, errors.New("operator profile requires a real detected incident")
	}
	op.incident = incidents.Incidents[0]
	var revision contract.IncidentRevision
	if err := trace.do(ctx, "incident_revision", op.client, "GET", fmt.Sprintf("/v1/incidents/%s/revisions/%d", op.incident.IncidentID, op.incident.CurrentRevision), nil, &revision); err != nil {
		return nil, err
	}
	if revision.IncidentID != op.incident.IncidentID || revision.Revision != op.incident.CurrentRevision || revision.Digest == "" {
		return nil, errors.New("incident revision identity missing")
	}
	op.incidentDigest = revision.Digest
	f, err := os.OpenFile(filepath.Join(dir, "operator.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	op.ledger = f
	op.preparedAt = time.Now()
	return op, nil
}

func (op *operatorRun) capture(ctx context.Context, r *protectedEvidence, base string) error {
	if r.Sensor {
		var raw contract.SensorRawEvidence
		if err := op.rawCall(ctx, "POST", "/v1/sensor/evidence/"+r.ID+"/access", contract.RawAccessRequest{Reason: "capacity profile exact sensor verification"}, &raw); err != nil {
			return err
		}
		if !raw.Verified || raw.EvidenceID != r.ID || raw.Record.Identity.EvidenceID() != r.ID {
			return errors.New("raw sensor not verified")
		}
		got := recordDigest(raw.Record)
		if r.Digest != "" && r.Digest != got {
			return errors.New("raw sensor changed")
		}
		r.Digest = got
		return nil
	}
	var raw contract.RawEvidence
	if err := op.rawCall(ctx, "POST", "/v1/evidence/"+r.ID+"/access", contract.RawAccessRequest{Reason: "capacity profile exact HTTP verification"}, &raw); err != nil {
		return err
	}
	if !raw.Verified || raw.EvidenceID != r.ID || raw.Record.Identity.EvidenceID() != r.ID {
		return errors.New("raw HTTP not verified")
	}
	got := recordDigest(raw.Record)
	if r.Digest != "" && r.Digest != got {
		return errors.New("raw HTTP changed")
	}
	r.Digest = got

	if len(raw.BodyURLs) != 2 || len(raw.Record.Blobs) != 2 {
		return errors.New("HTTP body reference set missing")
	}
	var bodies []protectedBody
	seen := map[string]bool{}
	for _, part := range raw.BodyURLs {
		if part.Part != contract.PartRequestBody && part.Part != contract.PartResponseBody {
			return errors.New("unexpected HTTP body part in reference profile")
		}
		if part.Path != "/v1/evidence/"+r.ID+"/body/"+part.Part || part.Size != 4096 {
			return errors.New("HTTP body URL or size differs from full reference profile")
		}
		if seen[part.Part] {
			return errors.New("duplicate HTTP body reference")
		}
		seen[part.Part] = true
		var expected *contract.BlobRef
		for i := range raw.Record.Blobs {
			if raw.Record.Blobs[i].Part == part.Part {
				expected = &raw.Record.Blobs[i]
			}
		}
		if expected == nil || expected.Size != part.Size || expected.SHA256 == "" {
			return errors.New("body URL does not match verified envelope")
		}
		current := protectedEvidence{Part: part.Path, BodySize: expected.Size, BodyDigest: expected.SHA256}
		bodyCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := op.readBody(bodyCtx, &current, base)
		cancel()
		if err != nil {
			return err
		}
		bodies = append(bodies, protectedBody{Part: part.Part, Path: part.Path, Digest: expected.SHA256, Size: expected.Size})
	}
	if len(r.Bodies) > 0 && recordDigest(r.Bodies) != recordDigest(bodies) {
		return errors.New("protected body reference set changed")
	}
	r.Bodies = bodies
	r.Part = bodies[0].Path
	r.BodyDigest = bodies[0].Digest
	r.BodySize = bodies[0].Size

	return nil
}

// Waiting for a permit never moves a due slot or extends its deadline. Only
// the ordered scheduler waits, so this adds no unbounded goroutine/request queue.
func acquireOperatorPermit(ctx context.Context, permits chan struct{}, deadline time.Time) error {
	waitCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if err := waitCtx.Err(); err != nil {
		return err
	}
	if !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	select {
	case permits <- struct{}{}:
		// Select may choose a ready permit when cancellation is also ready.
		if err := waitCtx.Err(); err != nil {
			<-permits
			return err
		}
		if !time.Now().Before(deadline) {
			<-permits
			return context.DeadlineExceeded
		}
		return nil
	case <-waitCtx.Done():
		return waitCtx.Err()
	}
}

func (op *operatorRun) start(start time.Time, duration time.Duration, base string) {
	ctx, cancel := context.WithCancel(context.Background())
	op.cancel = cancel
	op.expected = int(duration/time.Second) * operatorRate
	go func() {
		defer close(op.done)
		var wg sync.WaitGroup
		permits := make(chan struct{}, operatorConcurrency)
		count := int(duration/time.Second) * operatorRate
		for i := 0; i < count; i++ {
			due := start.Add(time.Duration(i) * time.Second / operatorRate)
			if wait := time.Until(due); wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
				}
			}
			entry := operatorEntry{Ordinal: i, Kind: []string{"http_query", "sensor_point", "http_point", "custody", "incident", "incident_revision", "sensor_raw", "http_body"}[i%8], Due: due}
			if ctx.Err() != nil {
				entry.Error = "operator schedule cancelled"
				entry.Finished = time.Now()
				op.record(entry)
				continue
			}

			if err := acquireOperatorPermit(ctx, permits, due.Add(2*time.Second)); err == nil {
				wg.Add(1)
				go func(e operatorEntry) {
					defer wg.Done()
					defer func() { <-permits }()
					e.Started = time.Now()
					ctx, cancel := context.WithDeadline(ctx, e.Due.Add(2*time.Second))
					defer cancel()
					var err error
					// A goroutine can be descheduled after admission. Queue and
					// scheduling time spend the original due-slot budget too.
					if ctx.Err() != nil || !time.Now().Before(e.Due.Add(2*time.Second)) {
						err = context.DeadlineExceeded
					} else {
						err = op.read(ctx, e.Ordinal, base)
					}
					e.Finished = time.Now()
					if err != nil {
						e.Error = err.Error()
					}
					op.record(e)
				}(entry)
			} else {
				entry.Finished = time.Now()
				entry.Error = err.Error()
				op.record(entry)
			}
		}
		wg.Wait()
		op.mu.Lock()
		if err := op.ledger.Sync(); err != nil {
			op.failure = errors.Join(op.failure, err)
		}
		if err := op.ledger.Close(); err != nil {
			op.failure = errors.Join(op.failure, err)
		}
		op.mu.Unlock()
	}()
}
func (op *operatorRun) record(e operatorEntry) {
	if e.Error == "" && !e.Due.IsZero() && (e.Started.Before(e.Due) || e.Finished.Before(e.Started) || e.Finished.After(e.Due.Add(2*time.Second))) {
		e.Error = "operator response did not complete within its scheduled two-second budget"
	}
	op.mu.Lock()
	defer op.mu.Unlock()
	if e.Error != "" && op.failure == nil {
		op.failure = errors.New(e.Error)
	}
	op.entries = append(op.entries, e)
	if err := json.NewEncoder(op.ledger).Encode(e); err != nil {
		op.failure = errors.Join(op.failure, err)
	}
}
func (op *operatorRun) read(ctx context.Context, i int, base string) error {
	sensor, httpEvidence := op.held[(i/8)%16], op.held[16+(i/8)%16]
	switch i % 8 {
	case 0:
		since := op.activeQuerySince(time.Now())
		var out contract.ObservationPage
		if err := op.client.Do(ctx, "POST", "/v1/observations/query", contract.ObservationQuery{Target: testenv.Target, Since: &since, Limit: 50}, &out); err != nil {
			return err
		}
		if len(out.Observations) == 0 {
			return errors.New("active HTTP query returned no observations")
		}
		for _, r := range out.Observations {
			if r.Target != testenv.Target || r.EvidenceID == "" {
				return errors.New("HTTP query returned wrong target/identity")
			}
		}
		return nil
	case 1:
		var out contract.SensorObservation
		if err := op.client.Do(ctx, "GET", "/v1/sensor/observations/"+sensor.ID, nil, &out); err != nil {
			return err
		}
		if out.EvidenceID != sensor.ID || out.Target != testenv.Target {
			return errors.New("sensor point identity differs")
		}
		return nil
	case 2:
		var out contract.Observation
		if err := op.client.Do(ctx, "GET", "/v1/observations/"+httpEvidence.ID, nil, &out); err != nil {
			return err
		}
		if out.EvidenceID != httpEvidence.ID || out.Target != testenv.Target {
			return errors.New("HTTP point identity differs")
		}
		return nil
	case 3:
		var out contract.CustodyStatus
		if err := op.client.Do(ctx, "GET", "/v1/evidence/"+sensor.ID+"/custody", nil, &out); err != nil {
			return err
		}
		if out.EvidenceID != sensor.ID || out.Target != testenv.Target {
			return errors.New("custody point identity differs")
		}
		return nil
	case 4, 5:
		path := "/v1/incidents/" + op.incident.IncidentID
		if i%8 == 5 {
			path = fmt.Sprintf("%s/revisions/%d", path, op.incident.CurrentRevision)
		}
		var out contract.IncidentRevision
		if err := op.client.Do(ctx, "GET", path, nil, &out); err != nil {
			return err
		}
		if out.IncidentID != op.incident.IncidentID || out.Target != testenv.Target || out.Revision < op.incident.CurrentRevision {
			return errors.New("incident identity or revision differs")
		}
		if i%8 == 5 && (out.Revision != op.incident.CurrentRevision || out.Digest != op.incidentDigest) {
			return errors.New("immutable incident revision changed")
		}
		return nil
	case 6:
		return op.capture(ctx, &sensor, base)
	default:
		if len(httpEvidence.Bodies) == 0 {
			return errors.New("operator HTTP body reference missing")
		}
		part := httpEvidence.Bodies[((i/8)/16)%len(httpEvidence.Bodies)]
		httpEvidence.Part, httpEvidence.BodyDigest, httpEvidence.BodySize = part.Path, part.Digest, part.Size
		return op.readBody(ctx, &httpEvidence, base)
	}
}

// noteOrder records part of the protection order, for reference runs.
func (op *operatorRun) noteOrder(fn func(*protectionOrder)) {
	op.mu.Lock()
	defer op.mu.Unlock()
	if op.order != nil {
		fn(op.order)
	}
}

func (op *operatorRun) result() map[string]any {
	op.mu.Lock()
	defer op.mu.Unlock()
	wantBodies := 0
	for _, r := range op.held {
		wantBodies += len(r.Bodies)
	}
	result := map[string]any{"profile": "reference-v1", "cohort_phase": op.cohortPhase, "cohort_prepared_at": op.preparedAt, "grant_valid_until": op.grantUntil, "rate_per_second": operatorRate, "max_in_flight": operatorConcurrency, "completed_entries": len(op.entries), "held": op.held, "preserved": op.preserved, "hold_id": op.hold.HoldID, "second_hold_id": op.second.HoldID, "preservation_job": op.job.JobID, "expected_entries": op.expected, "raw_expiry_crossed": op.expiryCrossed, "holds_released": op.released, "released_raw_expired": op.releasedExpired, "released_bodies_expired": op.releasedBodiesExpired, "preserved_routine_expired": op.preservedRoutineExpired, "expiry_checks": op.expiryChecks, "active_query_window": "the 30 s before now, or before the end of offered input once it stopped", "complete": op.failure == nil && op.expected > 0 && len(op.entries) == op.expected && op.expiryCrossed && op.released && op.releasedExpired == len(op.held) && op.releasedBodiesExpired == wantBodies && op.preservedRoutineExpired == len(op.preserved)}
	if op.order != nil {
		result["protection_order"] = op.order
	}
	if op.failure != nil {
		result["error"] = op.failure.Error()
	}
	if q := op.quietFrom.Load(); q != 0 {
		result["input_quiet_from"] = time.Unix(0, q).UTC()
	}
	return result
}

func (op *operatorRun) readBody(ctx context.Context, r *protectedEvidence, base string) error {
	if err := op.grantLive(0); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", base+r.Part, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+op.token)
	resp, err := op.bodyClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if err := op.grantLive(0); err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	if resp.StatusCode != 200 || int64(len(body)) != r.BodySize || hex.EncodeToString(sum[:]) != r.BodyDigest {
		return errors.New("operator body bytes incomplete or changed")
	}
	return nil
}
func (op *operatorRun) close() {
	op.closeOnce.Do(func() {
		if op.cancel != nil {
			op.cancel()
			<-op.done
		} else {
			op.ledger.Close()
		}
		op.bodyClient.CloseIdleConnections()
	})
}
func (op *operatorRun) err() error { op.mu.Lock(); defer op.mu.Unlock(); return op.failure }
func (op *operatorRun) verifyAndRelease(base string) error {
	if err := op.grantLive(240 * time.Second); err != nil {
		return err
	}
	<-op.done
	if err := op.err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if !op.expiryCrossed {
		return errors.New("operator protection check did not cross the raw retention boundary")
	}
	reads := map[string]time.Time{}
	if err := op.captureSetInto(ctx, base, reads, op.held, op.preserved); err != nil {
		return err
	}
	if err := op.verifyPreservedOnly(ctx); err != nil {
		return err
	}
	if op.order != nil {
		op.mu.Lock()
		for _, r := range op.held {
			op.order.HeldReads[r.ID] = reads[r.ID]
		}
		op.order.FirstReleaseRequested = time.Now()
		op.mu.Unlock()
	}
	var released contract.Hold
	if err := op.custodian.Do(ctx, "POST", "/v1/holds/"+op.hold.HoldID+"/release", contract.ReleaseHoldRequest{Reason: "qualification release after expiry verification"}, &released); err != nil {
		return err
	}
	if released.State != "released" {
		return errors.New("hold release not committed")
	}
	op.noteOrder(func(o *protectionOrder) { o.FirstReleased = time.Now() })
	// Prove retention has progressed before testing the remaining owner.
	// Otherwise an immediate read could succeed only because deletion has not
	// run yet, even if releasing the first hold incorrectly dropped both owners.
	var routine, secondOwned []protectedEvidence
	for i, r := range op.held {
		if i == 0 || i == 16 {
			secondOwned = append(secondOwned, r)
		} else {
			routine = append(routine, r)
		}
	}
	expiryCtx, expiryCancel := context.WithTimeout(context.Background(), 60*time.Second)
	if err := op.waitReleasedExpiry(expiryCtx, base, routine); err != nil {
		expiryCancel()
		return err
	}
	expiryCancel()
	ownerCtx, ownerCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer ownerCancel()
	ctx = ownerCtx
	var remaining contract.Hold
	if err := op.custodian.Do(ctx, "GET", "/v1/holds/"+op.second.HoldID, nil, &remaining); err != nil {
		return err
	}
	if remaining.HoldID != op.second.HoldID {
		return errors.New("second hold identity changed")
	}
	if err := validateOperatorHold(remaining, testenv.Target, []string{op.held[0].ID, op.held[16].ID}); err != nil {
		return err
	}
	// Releasing one owner must not release the second hold's raw dependency.
	for _, r := range []protectedEvidence{op.held[0], op.held[16]} {
		if err := op.capture(ctx, &r, base); err != nil {
			return fmt.Errorf("independent hold lost protection: %w", err)
		}
		op.noteOrder(func(o *protectionOrder) { o.SecondOwnerReads[r.ID] = time.Now() })
	}
	op.noteOrder(func(o *protectionOrder) { o.SecondReleaseRequested = time.Now() })
	if err := op.custodian.Do(ctx, "POST", "/v1/holds/"+op.second.HoldID+"/release", contract.ReleaseHoldRequest{Reason: "finish independent owner check"}, nil); err != nil {
		return err
	}
	op.noteOrder(func(o *protectionOrder) { o.SecondReleased = time.Now() })
	op.released = true
	// Preserved copies stay readable after routine owners are released.
	after := map[string]time.Time{}
	if err := op.captureSetInto(ctx, base, after, op.preserved); err != nil {
		return err
	}
	op.noteOrder(func(o *protectionOrder) { maps.Copy(o.PreservedReads, after) })
	// This is post-measurement lifecycle verification, not additional measured
	// operator traffic. The worker keeps running; every public call still has
	// its own two-second bound and at most four records are checked at once.
	expiryCtx, expiryCancel = context.WithTimeout(context.Background(), 60*time.Second)
	defer expiryCancel()
	return op.waitReleasedExpiry(expiryCtx, base, secondOwned)
}

func (op *operatorRun) rawCall(ctx context.Context, method, path string, in, out any) error {
	callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := op.grantLive(0); err != nil {
		return err
	}
	err := op.client.Do(callCtx, method, path, in, out)
	if liveErr := op.grantLive(0); liveErr != nil {
		return liveErr
	}
	return err
}

// Preparation is bounded by the same four-in-flight ceiling as measurement.
// Each selected record is processed exactly once; its distinct raw-envelope
// and body requests each keep their own two-second budget.
func (op *operatorRun) captureSet(ctx context.Context, base string, sets ...[]protectedEvidence) error {
	return op.captureSetInto(ctx, base, nil, sets...)
}

// captureSetInto is captureSet that also records, in into, when each exact
// read completed.
func (op *operatorRun) captureSetInto(ctx context.Context, base string, into map[string]time.Time, sets ...[]protectedEvidence) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var jobs []*protectedEvidence
	for _, set := range sets {
		for i := range set {
			jobs = append(jobs, &set[i])
		}
	}
	queue := make(chan *protectedEvidence, len(jobs))
	for _, job := range jobs {
		queue <- job
	}
	close(queue)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failure error
	for range operatorConcurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for record := range queue {
				if ctx.Err() != nil {
					return
				}
				if err := op.capture(ctx, record, base); err != nil {
					mu.Lock()
					failure = errors.Join(failure, fmt.Errorf("raw verification %s: %w", record.ID, err))
					mu.Unlock()
					cancel()
					return
				}
				if into != nil {
					at := time.Now()
					mu.Lock()
					into[record.ID] = at
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if failure != nil {
		return failure
	}
	return ctx.Err()
}

// waitReleasedExpiry rejects transient failures as proof of deletion. Only the
// scoped API's explicit expired/not-found answers count, after successful raw
// reads before release. Every HTTP body URL is checked too.
func (op *operatorRun) waitReleasedExpiry(ctx context.Context, base string, records []protectedEvidence) error {
	queue := make(chan protectedEvidence, len(records))
	for _, r := range records {
		queue <- r
	}
	close(queue)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failure error
	for range operatorConcurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range queue {
				bodies, err := op.waitRecordExpiry(ctx, base, r)
				mu.Lock()
				if err != nil {
					failure = errors.Join(failure, fmt.Errorf("released raw %s: %w", r.ID, err))
				} else {
					op.releasedExpired++
					op.releasedBodiesExpired += bodies
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return failure
}
func (op *operatorRun) waitRecordExpiry(ctx context.Context, base string, r protectedEvidence) (int, error) {
	path := "/v1/evidence/" + r.ID + "/access"
	if r.Sensor {
		path = "/v1/sensor/evidence/" + r.ID + "/access"
	}
	for {
		var out json.RawMessage
		err := op.rawCall(ctx, "POST", path, contract.RawAccessRequest{Reason: "qualification verifies released raw expiry"}, &out)
		op.noteExpiry(r.ID, err)
		if code := apiclient.Code(err); code == contract.ErrEvidenceExpired || code == contract.ErrNotFound {
			for _, body := range r.Bodies {
				callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				if err := op.grantLive(0); err != nil {
					cancel()
					return 0, err
				}
				err := op.client.Do(callCtx, "GET", body.Path, nil, &out)
				if liveErr := op.grantLive(0); liveErr != nil {
					cancel()
					return 0, liveErr
				}
				cancel()
				if code := apiclient.Code(err); code != contract.ErrEvidenceExpired && code != contract.ErrNotFound {
					return 0, fmt.Errorf("released body %s remains available or failed: %w", body.Part, err)
				}
			}
			return len(r.Bodies), nil
		}
		if err != nil {
			return 0, err
		}
		timer := time.NewTimer(500 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, ctx.Err()
		case <-timer.C:
		}
	}
}

func (op *operatorRun) verifyPreservedOnly(ctx context.Context) error {
	for _, r := range op.preserved {
		var custody contract.CustodyStatus
		callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := op.client.Do(callCtx, "GET", "/v1/evidence/"+r.ID+"/custody", nil, &custody)
		cancel()
		if err != nil {
			return err
		}
		a := custody.Availability
		if custody.EvidenceID != r.ID || a.ExpiredAt == nil || a.LocalCopy || a.State != contract.AvailabilityAvailable || len(a.Sources) != 1 || a.Sources[0] != contract.SourcePreserved {
			return fmt.Errorf("preservation not yet the sole surviving source for %s: %+v", r.ID, a)
		}
		checked := time.Now()
		op.noteOrder(func(o *protectionOrder) {
			o.PreservedRoutineExpiry[r.ID], o.PreservedCheckedAt[r.ID] = *a.ExpiredAt, checked
		})
		op.preservedRoutineExpired++
	}
	return nil
}

func exactOperatorIDs(want, got []string) error {
	if len(want) == 0 || len(want) != len(got) {
		return errors.New("operator selection size differs")
	}
	expected := map[string]bool{}
	for _, id := range want {
		if id == "" || expected[id] {
			return errors.New("operator selection has duplicate/empty identities")
		}
		expected[id] = true
	}
	for _, id := range got {
		if !expected[id] {
			return errors.New("operator outcome identity differs or repeats")
		}
		delete(expected, id)
	}
	if len(expected) > 0 {
		return errors.New("operator outcomes omitted selected identities")
	}
	return nil
}
func validateOperatorHold(h contract.Hold, target string, ids []string) error {
	if h.HoldID == "" || h.Target != target || h.State != "active" {
		return errors.New("operator hold identity/target/state invalid")
	}
	var actual []string
	for _, r := range h.Records {
		if r.Outcome != "held" {
			return fmt.Errorf("hold refused %s: %s", r.EvidenceID, r.Outcome)
		}
		actual = append(actual, r.EvidenceID)
	}
	return exactOperatorIDs(ids, actual)
}

func (op *operatorRun) noteExpiry(id string, err error) {
	op.mu.Lock()
	defer op.mu.Unlock()
	if op.expiryChecks == nil {
		op.expiryChecks = map[string]operatorExpiryState{}
	}
	if _, ok := op.expiryChecks[id]; !ok && len(op.expiryChecks) >= 64 {
		op.failure = errors.Join(op.failure, errors.New("expiry diagnostics exceed64identities"))
		return
	}
	state := op.expiryChecks[id]
	state.Attempts++
	state.LastErrorCode = apiclient.Code(err)
	if err == nil {
		at := time.Now()
		state.LastAvailableAt = &at
		state.LastError = ""
	} else {
		state.LastError = err.Error()
	}
	state.Expired = state.LastErrorCode == contract.ErrEvidenceExpired || state.LastErrorCode == contract.ErrNotFound
	op.expiryChecks[id] = state
	if state.Expired && op.order != nil {
		if _, seen := op.order.ExpiredObserved[id]; !seen {
			op.order.ExpiredObserved[id] = time.Now()
		}
	}
}

// An authorization deadline cannot be treated as evidence expiry. In this
// isolated fixture the issued grant is immutable; check its known real deadline
// before and after responses and retain a full verification budget before proof.
func (op *operatorRun) grantLive(remaining time.Duration) error {
	if op.grantUntil != nil && !time.Now().Add(remaining).Before(*op.grantUntil) {
		return errors.New("operator grant validity is insufficient; denial cannot prove evidence expiry")
	}
	return nil
}
