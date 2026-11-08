package q01bench

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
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
}
type operatorRun struct {
	client                *apiclient.Client
	bodyClient            *http.Client
	token                 string
	custodian             *apiclient.Client
	held, preserved       []protectedEvidence
	hold, second          contract.Hold
	job                   contract.PreservationJob
	incident              contract.IncidentSummary
	mu                    sync.Mutex
	entries               []operatorEntry
	failure               error
	done                  chan struct{}
	ledger                *os.File
	cancel                context.CancelFunc
	closeOnce             sync.Once
	expected              int
	preparedAt            time.Time
	expiryCrossed         bool
	released              bool
	releasedExpired       int
	releasedBodiesExpired int
}

func recordDigest(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (b *bench) prepareOperators(dir string) (result *operatorRun, setupErr error) {
	var op *operatorRun
	began := time.Now()
	defer func() {
		record := map[string]any{"started": began, "finished": time.Now(), "complete": setupErr == nil}
		if setupErr != nil {
			record["error"] = setupErr.Error()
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
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin := b.env.AdminClient()
	var issued contract.IssuedCredential
	if err := admin.Do(ctx, "POST", "/v1/admin/principals", contract.CreatePrincipalRequest{Name: "q01-operator-" + filepath.Base(dir), Role: contract.RoleReader}, &issued); err != nil {
		return nil, err
	}
	constraints := contract.GrantConstraints{MaxDurationSeconds: 900, MaxConcurrentActions: 1, MaxActionsPerHour: 1, MaxImpactFraction: 0.1, OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 600, MaxPredicateConditions: 4}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", contract.GrantSpec{Principal: issued.Principal.PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{contract.CapRawRead}, Constraints: constraints}, nil); err != nil {
		return nil, err
	}
	var who contract.Whoami
	if err := b.custodian.Do(ctx, "GET", "/v1/whoami", nil, &who); err != nil {
		return nil, err
	}
	if err := admin.Do(ctx, "POST", "/v1/admin/grants", contract.GrantSpec{Principal: who.Principal.PrincipalID, Targets: []string{testenv.Target}, Capabilities: []string{contract.CapEvidenceHold}, Constraints: constraints}, nil); err != nil {
		return nil, err
	}
	op = &operatorRun{client: apiclient.New(b.env.PlatformURL(), issued.Token, nil), token: issued.Token, custodian: b.custodian, bodyClient: &http.Client{Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 4, ResponseHeaderTimeout: 2 * time.Second}}, done: make(chan struct{})}
	since := time.Now().Add(-5 * time.Second)
	var sensor contract.SensorObservationPage
	if err := op.client.Do(ctx, "POST", "/v1/sensor/observations/query", contract.SensorQuery{Target: testenv.Target, Since: &since, Kinds: []string{contract.SensorLogFragment}, Limit: 64}, &sensor); err != nil {
		return nil, err
	}
	var httpPage contract.ObservationPage
	if err := op.client.Do(ctx, "POST", "/v1/observations/query", contract.ObservationQuery{Target: testenv.Target, Since: &since, Kinds: []string{contract.KindHTTPTransaction}, Limit: 100}, &httpPage); err != nil {
		return nil, err
	}
	var selected []protectedEvidence
	for _, s := range sensor.Observations {
		if len(selected) == 32 {
			break
		}
		selected = append(selected, protectedEvidence{ID: s.EvidenceID, Sensor: true})
	}
	if len(selected) != 32 {
		return nil, fmt.Errorf("operator profile needs32 recent sensor records, got%d", len(selected))
	}
	for _, o := range httpPage.Observations {
		if len(selected) == 64 {
			break
		}
		if o.HTTP != nil && (o.Stage == "" || o.Stage == contract.StageFinal) && o.Completeness.Status == contract.CompletenessComplete && o.HTTP.Request.Retained > 0 {
			selected = append(selected, protectedEvidence{ID: o.EvidenceID})
		}
	}
	if len(selected) != 64 {
		return nil, fmt.Errorf("operator profile needs32 recent final HTTP records, got%d", len(selected)-32)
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
	if err := op.custodian.Do(ctx, "POST", "/v1/holds", contract.HoldRequest{Target: testenv.Target, EvidenceIDs: holdIDs, Reason: "bounded capacity qualification raw hold", IdempotencyKey: "q01-hold-" + filepath.Base(dir)}, &op.hold); err != nil {
		return nil, err
	}
	if len(op.hold.Records) != 32 {
		return nil, errors.New("hold omitted outcomes")
	}
	for _, r := range op.hold.Records {
		if r.Outcome != "held" {
			return nil, fmt.Errorf("hold refused %s: %s", r.EvidenceID, r.Outcome)
		}
	}
	if err := op.custodian.Do(ctx, "POST", "/v1/holds", contract.HoldRequest{Target: testenv.Target, EvidenceIDs: []string{op.held[0].ID, op.held[16].ID}, Reason: "independent hold ownership", IdempotencyKey: "q01-second-hold-" + filepath.Base(dir)}, &op.second); err != nil {
		return nil, err
	}
	if err := op.custodian.Do(ctx, "POST", "/v1/preservation/jobs", contract.PreservationRequest{Target: testenv.Target, EvidenceIDs: preserveIDs, Reason: "bounded capacity qualification preservation", IdempotencyKey: "q01-preserve-" + filepath.Base(dir)}, &op.job); err != nil {
		return nil, err
	}
	for op.job.State == contract.PreservationRunning {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
		if err := op.custodian.Do(ctx, "GET", "/v1/preservation/jobs/"+op.job.JobID, nil, &op.job); err != nil {
			return nil, err
		}
	}
	if op.job.State != contract.PreservationComplete || len(op.job.Records) != 32 {
		return nil, fmt.Errorf("preservation incomplete: %+v", op.job)
	}
	for _, r := range op.job.Records {
		if r.State != contract.PreservedDone {
			return nil, fmt.Errorf("preservation missing outcome: %+v", r)
		}
	}
	if err := op.captureSet(ctx, b.env.PlatformURL(), op.held, op.preserved); err != nil {
		return nil, err
	}
	var incidents contract.IncidentList
	if err := op.client.Do(ctx, "GET", "/v1/incidents?target="+testenv.Target+"&limit=1", nil, &incidents); err != nil {
		return nil, err
	}
	if len(incidents.Incidents) == 0 {
		return nil, errors.New("operator profile requires a real detected incident")
	}
	op.incident = incidents.Incidents[0]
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
		if !raw.Verified || raw.EvidenceID != r.ID {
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
	if !raw.Verified || raw.EvidenceID != r.ID {
		return errors.New("raw HTTP not verified")
	}
	got := recordDigest(raw.Record)
	if r.Digest != "" && r.Digest != got {
		return errors.New("raw HTTP changed")
	}
	r.Digest = got

	if len(raw.BodyURLs) == 0 || len(raw.BodyURLs) != len(raw.Record.Blobs) {
		return errors.New("HTTP body reference set missing")
	}
	var bodies []protectedBody
	seen := map[string]bool{}
	for _, part := range raw.BodyURLs {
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

			select {
			case permits <- struct{}{}:
				wg.Add(1)
				go func(e operatorEntry) {
					defer wg.Done()
					defer func() { <-permits }()
					e.Started = time.Now()
					ctx, cancel := context.WithDeadline(ctx, e.Due.Add(2*time.Second))
					defer cancel()
					err := op.read(ctx, e.Ordinal, base)
					e.Finished = time.Now()
					if err != nil {
						e.Error = err.Error()
					}
					op.record(e)
				}(entry)
			default:
				entry.Finished = time.Now()
				entry.Error = "operator concurrency limit reached"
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
	var out json.RawMessage
	switch i % 8 {
	case 0:
		since := time.Now().Add(-30 * time.Second)
		return op.client.Do(ctx, "POST", "/v1/observations/query", contract.ObservationQuery{Target: testenv.Target, Since: &since, Limit: 50}, &out)
	case 1:
		return op.client.Do(ctx, "GET", "/v1/sensor/observations/"+sensor.ID, nil, &out)
	case 2:
		return op.client.Do(ctx, "GET", "/v1/observations/"+httpEvidence.ID, nil, &out)
	case 3:
		return op.client.Do(ctx, "GET", "/v1/evidence/"+sensor.ID+"/custody", nil, &out)
	case 4:
		return op.client.Do(ctx, "GET", "/v1/incidents/"+op.incident.IncidentID, nil, &out)
	case 5:
		return op.client.Do(ctx, "GET", fmt.Sprintf("/v1/incidents/%s/revisions/%d", op.incident.IncidentID, op.incident.CurrentRevision), nil, &out)
	case 6:
		return op.capture(ctx, &sensor, base)
	default:
		if len(httpEvidence.Bodies) == 0 {
			return errors.New("operator HTTP body reference missing")
		}
		part := httpEvidence.Bodies[(i/8)%len(httpEvidence.Bodies)]
		httpEvidence.Part, httpEvidence.BodyDigest, httpEvidence.BodySize = part.Path, part.Digest, part.Size
		return op.readBody(ctx, &httpEvidence, base)
	}
}
func (op *operatorRun) result() map[string]any {
	op.mu.Lock()
	defer op.mu.Unlock()
	result := map[string]any{"profile": "reference-v1", "rate_per_second": operatorRate, "max_in_flight": operatorConcurrency, "completed_entries": len(op.entries), "held": op.held, "preserved": op.preserved, "hold_id": op.hold.HoldID, "second_hold_id": op.second.HoldID, "preservation_job": op.job.JobID, "expected_entries": op.expected, "raw_expiry_crossed": op.expiryCrossed, "holds_released": op.released, "released_raw_expired": op.releasedExpired, "released_bodies_expired": op.releasedBodiesExpired, "complete": op.failure == nil && len(op.entries) == op.expected}
	if op.failure != nil {
		result["error"] = op.failure.Error()
	}
	return result
}

func (op *operatorRun) readBody(ctx context.Context, r *protectedEvidence, base string) error {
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
	<-op.done
	if err := op.err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if !op.expiryCrossed {
		return errors.New("operator protection check did not cross the raw retention boundary")
	}
	if err := op.captureSet(ctx, base, op.held, op.preserved); err != nil {
		return err
	}
	var released contract.Hold
	if err := op.custodian.Do(ctx, "POST", "/v1/holds/"+op.hold.HoldID+"/release", contract.ReleaseHoldRequest{Reason: "qualification release after expiry verification"}, &released); err != nil {
		return err
	}
	if released.State != "released" {
		return errors.New("hold release not committed")
	}
	// Releasing one owner must not release the second hold's raw dependency.
	for _, r := range []protectedEvidence{op.held[0], op.held[16]} {
		if err := op.capture(ctx, &r, base); err != nil {
			return fmt.Errorf("independent hold lost protection: %w", err)
		}
	}
	if err := op.custodian.Do(ctx, "POST", "/v1/holds/"+op.second.HoldID+"/release", contract.ReleaseHoldRequest{Reason: "finish independent owner check"}, nil); err != nil {
		return err
	}
	op.released = true
	// Preserved copies stay readable after routine owners are released.
	if err := op.captureSet(ctx, base, op.preserved); err != nil {
		return err
	}
	// This is post-measurement lifecycle verification, not additional measured
	// operator traffic. The worker keeps running; every public call still has
	// its own two-second bound and at most four records are checked at once.
	expiryCtx, expiryCancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer expiryCancel()
	return op.waitReleasedExpiry(expiryCtx, base)
}

func (op *operatorRun) rawCall(ctx context.Context, method, path string, in, out any) error {
	callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return op.client.Do(callCtx, method, path, in, out)
}

// Preparation is bounded by the same four-in-flight ceiling as measurement.
// Each selected record is processed exactly once; its distinct raw-envelope
// and body requests each keep their own two-second budget.
func (op *operatorRun) captureSet(ctx context.Context, base string, sets ...[]protectedEvidence) error {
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
func (op *operatorRun) waitReleasedExpiry(ctx context.Context, base string) error {
	queue := make(chan protectedEvidence, len(op.held))
	for _, r := range op.held {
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
		if code := apiclient.Code(err); code == contract.ErrEvidenceExpired || code == contract.ErrNotFound {
			for _, body := range r.Bodies {
				callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				err := op.client.Do(callCtx, "GET", body.Path, nil, &out)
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
