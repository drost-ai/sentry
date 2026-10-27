package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/jackc/pgx/v5"
)

// overloadLoad is the constant background load of the overload run: rate
// requests per second of 4 KiB request and response pairs over both
// gateways, recording when each was sent and how it was answered.
type overloadLoad struct {
	mu   sync.Mutex
	sent []loadSample
	stop chan struct{}
	done chan struct{}
}

type loadSample struct {
	at   time.Time
	code int
	ms   int64
}

func (e *envelope) startLoad(rate int) *overloadLoad {
	l := &overloadLoad{stop: make(chan struct{}), done: make(chan struct{})}
	body := make([]byte, 4096)
	for i := range body {
		body[i] = 'o'
	}
	go func() {
		defer close(l.done)
		var wg sync.WaitGroup
		defer wg.Wait()
		tick := time.NewTicker(time.Second / time.Duration(rate))
		defer tick.Stop()
		sem := make(chan struct{}, 256)
		for i := 0; ; i++ {
			select {
			case <-l.stop:
				return
			case <-tick.C:
			}
			select {
			case sem <- struct{}{}:
			default:
				l.mu.Lock()
				l.sent = append(l.sent, loadSample{at: time.Now(), code: -1})
				l.mu.Unlock()
				continue
			}
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				defer func() { <-sem }()
				at := time.Now()
				code, d := e.send(i, "POST", "/api/exchange", body, "192.0.2.50")
				l.mu.Lock()
				l.sent = append(l.sent, loadSample{at: at, code: code, ms: d.Milliseconds()})
				l.mu.Unlock()
			}(i)
		}
	}()
	return l
}

func (l *overloadLoad) finish() { close(l.stop); <-l.done }

// window summarizes the client side of [from, to).
func (l *overloadLoad) window(from, to time.Time) map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	var lat []int64
	n, ok, failed, skipped := 0, 0, 0, 0
	for _, s := range l.sent {
		if s.at.Before(from) || !s.at.Before(to) {
			continue
		}
		n++
		switch {
		case s.code == -1:
			skipped++
		case s.code == 200:
			ok++
			lat = append(lat, s.ms)
		default:
			failed++
		}
	}
	return map[string]any{"requests": n, "answered_200": ok, "failed": failed, "client_skipped": skipped, "client_latency_ms": percentiles(lat)}
}

// phase is one fault window of the overload run.
type phase struct {
	Name     string           `json:"name"`
	Fault    string           `json:"fault"`
	StartS   float64          `json:"start_s"`
	EndS     float64          `json:"end_s"`
	Client   map[string]any   `json:"client"`
	Durable  map[string]int64 `json:"observed_to_local_durable_ms"`
	Health   map[string]any   `json:"health"`
	Recovery map[string]any   `json:"recovery,omitempty"`
	Notes    []string         `json:"notes,omitempty"`
	// PeakRSS is each process\'s peak since the previous phase was
	// measured (MiB).
	PeakRSS map[string]float64 `json:"peak_rss_mib_since_previous_phase"`
}

// TestE03Overload exercises E03-A38 (SC-14) on real processes under a
// constant 50 requests/s: a slow and then unavailable archive (the S3/KMS
// test-only protocol fixture, faults injected through its control API), a
// disabled KMS key, a PostgreSQL write stall (PostgreSQL catalog only), a
// frozen platform until a small gateway spool is full, and verification
// fanout of controls across both gateways, also during the archive
// outage. For each window it reports client success and latency,
// observed -> local_durable, archive backlog and status from health, and
// how long the backlog took to drain afterwards. Opt in with
// SENTRY_E03_OVERLOAD=<report.json>.
func TestE03Overload(t *testing.T) {
	dst := os.Getenv("SENTRY_E03_OVERLOAD")
	if dst == "" {
		t.Skip("set SENTRY_E03_OVERLOAD=<report.json> to run the overload phases")
	}
	// The TEST-ONLY S3/KMS protocol fixture, in this process, on loopback.
	fx := t.TempDir()
	const keyARN = "arn:aws:kms:us-test-1:000000000000:key/e03-overload"
	os.WriteFile(filepath.Join(fx, "admin.token"), []byte("fixture-admin-token-overload00"), 0o600)
	s3allow := []string{"s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts", "s3:GetObject", "s3:GetObjectVersion", "s3:ListBucketVersions",
		"s3:ListBucketMultipartUploads", "s3:GetBucketVersioning", "s3:GetLifecycleConfiguration", "s3:GetBucketObjectLockConfiguration"}
	creds := map[string]fixture.ObjectStoreCredential{
		"writer":  {AccessKey: "AKIAOVLWRITER", SecretKey: "overload-writer-secret", Prefix: "e03-overload/", Allow: s3allow},
		"reader":  {AccessKey: "AKIAOVLREADER", SecretKey: "overload-reader-secret", Prefix: "e03-overload/", Allow: []string{"s3:GetObject", "s3:GetObjectVersion", "s3:ListBucketVersions"}},
		"deleter": {AccessKey: "AKIAOVLDELETE", SecretKey: "overload-delete-secret", Prefix: "e03-overload/", Allow: []string{"s3:DeleteObjectVersion", "s3:ListBucketVersions"}},
		"kms":     {AccessKey: "AKIAOVLKMS", SecretKey: "overload-kms-secret", Allow: []string{"kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"}, KMSKeys: []string{keyARN}},
	}
	var list []fixture.ObjectStoreCredential
	files := map[string]string{}
	for name, c := range creds {
		list = append(list, c)
		files[name] = filepath.Join(fx, name+".json")
		data, _ := json.Marshal(map[string]string{"access_key_id": c.AccessKey, "secret_access_key": c.SecretKey})
		os.WriteFile(files[name], data, 0o600)
	}
	store, err := fixture.NewObjectStore(fixture.ObjectStoreConfig{Format: fixture.ObjectStoreFormat, Region: "us-test-1",
		Buckets: []fixture.ObjectStoreBucket{{Name: "archive", Versioning: "Enabled"}}, Credentials: list,
		KMSKeys: []fixture.ObjectStoreKMSKey{{ARN: keyARN, Enabled: true}}, AdminTokenFile: filepath.Join(fx, "admin.token")})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(store)
	t.Cleanup(srv.Close)
	ctl := fixture.Control{URL: srv.URL, Token: "fixture-admin-token-overload00"}
	const spoolLimit = 8 << 20
	e := startEnvelope(t, "two-gateway", "e03-overload", func(p map[string]any) {
		p["archive"] = map[string]any{"adapter": "s3", "trace": true, "segment_max_age_s": 5, "overdue_after_s": 60,
			"s3": map[string]any{"bucket": "archive", "prefix": "e03-overload/", "region": "us-test-1", "test_only_endpoint": srv.URL,
				"writer": map[string]any{"credentials_file": files["writer"]}, "reader": map[string]any{"credentials_file": files["reader"]},
				"deleter": map[string]any{"credentials_file": files["deleter"]}},
			"keys": map[string]any{"provider": "aws-kms", "key_arn": keyARN, "region": "us-test-1", "test_only_endpoint": srv.URL,
				"credentials": map[string]any{"credentials_file": files["kms"]}}}
		p["gateway"].(map[string]any)["limits"] = map[string]any{"max_spool_bytes": spoolLimit}
	})
	if keep := os.Getenv("SENTRY_E03_KEEP_LOGS"); keep != "" {
		// Runs before the installation is stopped and its state removed.
		t.Cleanup(func() {
			os.MkdirAll(keep, 0o700)
			logs, _ := os.ReadDir(filepath.Join(e.state, "logs"))
			for _, f := range logs {
				if data, err := os.ReadFile(filepath.Join(e.state, "logs", f.Name())); err == nil {
					os.WriteFile(filepath.Join(keep, f.Name()), data, 0o600)
				}
			}
			for gw, trace := range e.traces {
				if data, err := os.ReadFile(trace); err == nil {
					os.WriteFile(filepath.Join(keep, gw+"-delivery-trace.jsonl"), data, 0o600)
				}
				if data, err := os.ReadFile(filepath.Join(filepath.Dir(trace), "spool.db")); err == nil {
					os.WriteFile(filepath.Join(keep, gw+"-spool.db"), data, 0o600)
				}
			}
		})
	}
	catalog := "bbolt"
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
		catalog = "postgresql"
	}
	report := map[string]any{"format": "drost.sentry.e03-overload.v1", "label": os.Getenv("SENTRY_E03_ENVELOPE_LABEL"), "host": hostDescription(), "catalog": catalog,
		"archive": "S3 adapter against the TEST-ONLY S3/KMS protocol fixture (not AWS), segment_max_age_s 5, overdue_after_s 60; aws-kms key provider against the same fixture",
		"load":    "50 requests/s, 4 KiB request and response, alternating two gateways", "gateway_max_spool_bytes": spoolLimit,
		"started_at_pt": time.Now().In(pacific()).Format("2006-01-02 15:04:05 MST")}
	write := func() {
		out, _ := json.MarshalIndent(report, "", "  ")
		os.WriteFile(dst, append(out, '\n'), 0o600)
	}
	mon := e.monitor()
	load := e.startLoad(50)
	t0 := time.Now()
	var phases []phase
	measure := func(name, fault string, from, to time.Time, recovery map[string]any, notes ...string) {
		traces := e.tracesSince(from)
		var durable []int64
		for _, tr := range traces {
			if isFinal(tr) && tr.ObservedAt.Before(to) {
				durable = append(durable, msBetween(tr.ObservedAt, tr.LocalDurableAt))
			}
		}
		mon.mu.Lock()
		var pendingMax, lagMax, unanswered int
		var oldestMax float64
		statuses := map[string]int{}
		for _, s := range mon.samples {
			if s.At.Before(from) || !s.At.Before(to) {
				continue
			}
			if !s.OK {
				unanswered++
				continue
			}
			pendingMax, lagMax, oldestMax = max(pendingMax, s.Pending), max(lagMax, s.DetectorLag), max(oldestMax, s.OldestPending)
			statuses[s.ArchiveStatus]++
		}
		mon.mu.Unlock()
		e.sampler.mu.Lock()
		peak := map[string]float64{}
		for k, v := range e.sampler.maxRSS {
			peak[k] = round2(float64(v) / 1024)
			e.sampler.maxRSS[k] = 0
		}
		e.sampler.mu.Unlock()
		phases = append(phases, phase{Name: name, PeakRSS: peak, Fault: fault, StartS: round2(from.Sub(t0).Seconds()), EndS: round2(to.Sub(t0).Seconds()),
			Client: load.window(from, to), Durable: percentiles(durable), Recovery: recovery, Notes: notes,
			Health: map[string]any{"archive_pending_max": pendingMax, "archive_oldest_pending_max_s": round2(oldestMax), "archive_status_samples": statuses, "detector_lag_max": lagMax, "health_unanswered": unanswered}})
		report["phases"] = phases
		write()
	}
	hold := func(d time.Duration) (time.Time, time.Time) {
		from := time.Now()
		time.Sleep(d)
		return from, time.Now()
	}

	// verify creates a request-deny control and measures its stages.
	var grant map[string]any
	g, _ := os.ReadFile(filepath.Join(e.state, "secrets", "clients", "defender.grant.json"))
	json.Unmarshal(g, &grant)
	nControl := 0
	verify := func() map[string]any {
		nControl++
		var obs struct {
			Observations []struct {
				EvidenceID string `json:"evidence_id"`
			} `json:"observations"`
		}
		e.api("reader", "POST", "/v1/observations/query", map[string]any{"target": e.target, "limit": 1}, &obs)
		if len(obs.Observations) == 0 {
			return map[string]any{"error": "no observation to cite"}
		}
		deny := map[string]any{"methods": []string{"POST"}, "route": map[string]any{"route_id": "upload"},
			"headers": []any{map[string]any{"name": fmt.Sprintf("x-overload-%d", nControl), "op": "present"}}}
		var preview map[string]any
		if code := e.api("defender", "POST", "/v1/actions/preview", map[string]any{"type": "gateway.request_deny", "target": e.target, "deny": deny}, &preview); code != 200 {
			return map[string]any{"error": fmt.Sprintf("preview %d", code)}
		}
		start := time.Now()
		var act map[string]any
		code := e.api("defender", "POST", "/v1/actions", map[string]any{"format": "drost.sentry.action-request.v2", "type": "gateway.request_deny", "target": e.target, "mode": "enforce",
			"duration_seconds": 300, "grant_id": grant["grant_id"], "grant_revision": grant["revision"], "preview_id": preview["preview_id"],
			"citations": map[string]any{"evidence_ids": []string{obs.Observations[0].EvidenceID}}, "reason": "overload: verification fanout",
			"idempotency_key": fmt.Sprintf("overload-%d-%d", nControl, start.UnixNano()), "agent_name": "overload", "agent_version": "1", "deny": deny}, &act)
		if code != 201 {
			return map[string]any{"error": fmt.Sprintf("action %d %v", code, act["error"])}
		}
		id := act["action_id"].(string)
		var a struct {
			State        string     `json:"state"`
			CreatedAt    time.Time  `json:"created_at"`
			AuthorizedAt *time.Time `json:"authorized_at"`
			Applied      *struct {
				AppliedAt time.Time `json:"applied_at"`
			} `json:"applied"`
			Verification *struct {
				VerifiedAt *time.Time `json:"verified_at"`
			} `json:"verification"`
			Rollout *struct {
				Eligible  int `json:"eligible_executors"`
				Applied   int `json:"applied_executors"`
				Executors []struct {
					AckedAt *time.Time `json:"acked_at"`
				} `json:"executors"`
			} `json:"rollout"`
		}
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			e.api("defender", "GET", "/v1/actions/"+id, nil, &a)
			if a.State == "verified" || a.State == "verification_failed" || a.State == "failed" || a.State == "denied" {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		out := map[string]any{"state": a.State, "client_wall_ms": time.Since(start).Milliseconds()}
		if a.AuthorizedAt != nil {
			out["created_to_authorized_ms"] = a.AuthorizedAt.Sub(a.CreatedAt).Milliseconds()
		}
		if a.Rollout != nil {
			out["executors_eligible"], out["executors_applied"] = a.Rollout.Eligible, a.Rollout.Applied
			var last time.Time
			for _, x := range a.Rollout.Executors {
				if x.AckedAt != nil && x.AckedAt.After(last) {
					last = *x.AckedAt
				}
			}
			if !last.IsZero() {
				out["created_to_last_executor_ack_ms"] = last.Sub(a.CreatedAt).Milliseconds()
			}
		}
		if a.Verification != nil && a.Verification.VerifiedAt != nil {
			out["created_to_verified_ms"] = a.Verification.VerifiedAt.Sub(a.CreatedAt).Milliseconds()
		}
		e.api("defender", "POST", "/v1/actions/"+id+"/revoke", map[string]any{"reason": "overload measurement done"}, nil)
		return out
	}
	// recovered waits until the archive backlog is gone: under the
	// continuing load something is always pending, so recovery is the
	// oldest pending record being no older than two segment ages again.
	recovered := func(limit time.Duration) map[string]any {
		start := time.Now()
		for time.Since(start) < limit {
			if s := e.health(); s.OK && s.OldestPending <= 10 {
				return map[string]any{"archive_backlog_recovered_s": round2(time.Since(start).Seconds()), "recovered": true, "pending_then": s.Pending}
			}
			time.Sleep(500 * time.Millisecond)
		}
		return map[string]any{"archive_backlog_recovered_s": round2(time.Since(start).Seconds()), "recovered": false}
	}
	want := map[string]bool{}
	for _, p := range strings.Split(os.Getenv("SENTRY_E03_OVERLOAD_PHASES"), ",") {
		if p != "" {
			want[p] = true
		}
	}
	run := func(p string) bool { return len(want) == 0 || want[p] }

	from, to := hold(30 * time.Second)
	measure("baseline", "none", from, to, nil)

	// The archive answers slowly: every PUT and part upload waits 3 s.
	if run("archive_slow") {
		for _, op := range []string{"PutObject", "UploadPart", "CompleteMultipartUpload"} {
			if err := ctl.Do("POST", "/__fixture/faults", map[string]any{"op": op, "mode": "delay", "delay_ms": 3000, "count": 100000}, nil); err != nil {
				t.Fatal(err)
			}
		}
		from, to = hold(45 * time.Second)
		ctl.ClearFaults()
		measure("archive_slow", "S3 PUT/UploadPart/Complete delayed 3 s each", from, to, recovered(3*time.Minute))
	}

	// The archive is unavailable past the overdue bound; a control is
	// verified meanwhile (the control lane is not behind the archive).
	if run("archive_unavailable") {
		for _, op := range []string{"PutObject", "UploadPart", "CreateMultipartUpload", "CompleteMultipartUpload"} {
			if err := ctl.Fault(op, "fail", 100000, 503, "ServiceUnavailable"); err != nil {
				t.Fatal(err)
			}
		}
		from = time.Now()
		time.Sleep(20 * time.Second)
		during := verify()
		time.Sleep(65 * time.Second)
		to = time.Now()
		var outage struct {
			Records []struct {
				EvidenceID string `json:"evidence_id"`
			} `json:"records"`
		}
		e.api("reader", "GET", "/v1/custody?target="+e.target+"&state=overdue", nil, &outage)
		ctl.ClearFaults()
		rec := recovered(5 * time.Minute)
		if len(outage.Records) > 0 {
			var c struct {
				History []struct {
					Transition string `json:"transition"`
				} `json:"history"`
			}
			e.api("reader", "GET", "/v1/evidence/"+outage.Records[0].EvidenceID+"/custody", nil, &c)
			var h []string
			for _, x := range c.History {
				h = append(h, x.Transition)
			}
			rec["sample_custody_history"] = strings.Join(h, ",")
		}
		rec["overdue_records_listed"] = len(outage.Records)
		measure("archive_unavailable", "S3 writes fail 503 for about 85 s (overdue bound 60 s)", from, to, rec, fmt.Sprintf("control created during the outage: %v", during))
	}

	// The KMS key is disabled: sealing pauses, nothing is lost.
	if run("key_unavailable") {
		if err := ctl.SetKMSKey(keyARN, false); err != nil {
			t.Fatal(err)
		}
		from, to = hold(45 * time.Second)
		ctl.SetKMSKey(keyARN, true)
		measure("key_unavailable", "KMS key disabled for 45 s", from, to, recovered(5*time.Minute))
	}

	// A PostgreSQL write stall: an exclusive lock on the catalog table.
	if catalog == "postgresql" && run("catalog_write_stall") {
		dsn, _ := os.ReadFile(filepath.Join(e.dir, "db-secrets", "owner.dsn"))
		conn, err := pgx.Connect(context.Background(), strings.TrimSpace(string(dsn)))
		if err != nil {
			t.Fatal(err)
		}
		from = time.Now()
		tx, err := conn.Begin(context.Background())
		if err == nil {
			_, err = tx.Exec(context.Background(), "LOCK TABLE sentry_catalog.catalog_entries IN EXCLUSIVE MODE")
		}
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(15 * time.Second)
		tx.Rollback(context.Background())
		conn.Close(context.Background())
		to = time.Now()
		time.Sleep(10 * time.Second)
		measure("catalog_write_stall", "PostgreSQL catalog table locked against writes for 15 s", from, time.Now(), map[string]any{"stall_s": round2(to.Sub(from).Seconds())})
	} else {
		report["catalog_write_stall"] = "not applicable: bbolt catalog (run with SENTRY_TEST_CATALOG=postgresql)"
	}

	// The platform is frozen until the gateways' 8 MiB spools are full; the
	// availability-preferred gateway keeps forwarding and records the
	// captures it cannot keep as a gap; delivery drains after the thaw.
	if run("platform_frozen_spool_full") {
		pid := e.op.pid("platform")
		syscall.Kill(pid, syscall.SIGSTOP)
		from = time.Now()
		time.Sleep(75 * time.Second)
		syscall.Kill(pid, syscall.SIGCONT)
		to = time.Now()
		// Backlog: every request answered while the platform was frozen either
		// reaches the platform as a final record or is counted in a capture gap.
		answered := load.window(from, to)["answered_200"].(int)
		var finals, gapped int
		var gapList []map[string]any
		drained := false
		for time.Since(to) < 5*time.Minute {
			finals = 0
			for _, tr := range e.tracesSince(from) {
				if isFinal(tr) && tr.ObservedAt.Before(to) {
					finals++
				}
			}
			// The events API scans the journal in bounded pages: follow
			// next_cursor to the end.
			type gapEvent struct {
				RecordedAt time.Time `json:"recorded_at"`
				Subject    struct {
					ID string `json:"id"`
				} `json:"subject"`
			}
			var gapEvents []gapEvent
			for cursor := ""; ; {
				var page struct {
					Events     []gapEvent `json:"events"`
					NextCursor string     `json:"next_cursor"`
				}
				if e.api("reader", "GET", "/v1/events?types=capture.gap&limit=500&target="+e.target+"&cursor="+cursor, nil, &page) != 200 || page.NextCursor == "" || page.NextCursor == cursor {
					break
				}
				gapEvents = append(gapEvents, page.Events...)
				cursor = page.NextCursor
			}
			gapped, gapList = 0, nil
			for _, ev := range gapEvents {
				if ev.RecordedAt.Before(from) {
					continue
				}
				var o struct {
					Gap *struct {
						Reason            string    `json:"reason"`
						FirstAt           time.Time `json:"first_at"`
						LastAt            time.Time `json:"last_at"`
						Requests          int       `json:"requests"`
						ForwardedRequests int       `json:"forwarded_requests"`
					} `json:"gap"`
					Producer string `json:"producer"`
				}
				e.api("reader", "GET", "/v1/observations/"+ev.Subject.ID, nil, &o)
				if o.Gap != nil {
					gapped += o.Gap.Requests
					gapList = append(gapList, map[string]any{"reason": o.Gap.Reason, "requests": o.Gap.Requests, "forwarded_requests": o.Gap.ForwardedRequests,
						"first_s": round2(o.Gap.FirstAt.Sub(t0).Seconds()), "last_s": round2(o.Gap.LastAt.Sub(t0).Seconds())})
				}
			}
			if finals+gapped >= answered {
				drained = true
				break
			}
			time.Sleep(time.Second)
		}
		measure("platform_frozen_spool_full", "platform SIGSTOP for 75 s; gateway spool limit 8 MiB (both gateways)", from, to,
			map[string]any{"answered_during_freeze": answered, "final_records_delivered": finals, "requests_in_capture_gaps": gapped, "capture_gaps": gapList,
				"backlog_accounted_after_thaw_s": round2(time.Since(to).Seconds()), "backlog_accounted": drained},
			"observed_to_local_durable here is the delay of records captured while the platform was frozen")
	}

	// Verification fanout: three controls in turn across both gateways.
	var fanout []map[string]any
	for i := 0; i < 3; i++ {
		fanout = append(fanout, verify())
		time.Sleep(3 * time.Second)
	}
	report["verification_fanout"] = fanout
	load.finish()
	report["resources"] = mon.finish()
	report["finished_at_pt"] = time.Now().In(pacific()).Format("2006-01-02 15:04:05 MST")
	write()
	t.Logf("report written to %s", dst)
}
