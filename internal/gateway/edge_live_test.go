package gateway_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

// liveRecords returns the committed records of one request, in commit order.
func liveRecords(t *testing.T, env *testenv.Env, requestID string) []*contract.ProducerRecord {
	t.Helper()
	var out []*contract.ProducerRecord
	for _, ev := range env.Events(contract.EventObservationRecorded) {
		rec, _, err := env.Store().RawRecord(ev.Subject.ID)
		if err != nil {
			continue
		}
		if (rec.HTTP != nil && rec.HTTP.RequestID == requestID) || (rec.Segment != nil && rec.Segment.RequestID == requestID) {
			out = append(out, rec)
		}
	}
	return out
}

func apiGet(t *testing.T, env *testenv.Env, who, path string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest("GET", env.PlatformURL()+path, nil)
	req.Header.Set("Authorization", "Bearer "+env.Tokens[who])
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

// grantReader gives the reader raw reads and the defender projected reads.
func liveGrants(t *testing.T, env *testenv.Env) {
	t.Helper()
	cfg := contract.TargetConfig{Format: contract.FormatTargetConfig, Target: "demo-web", Routes: []contract.RouteDef{{ID: "events", Op: "exact", Path: "/events"}, {ID: "upload", Op: "exact", Path: "/upload"}},
		ProtectedRoutes: []contract.RouteDef{}, Limits: contract.TargetLimits{MaxActiveControls: 8, MaxActionsPerHour: 100, MaxTotalImpactFraction: 0.9, MinBaselineSamples: 1, MaxBaselineAgeSeconds: 3600, BaselineWindowSeconds: 3600, MaxBaselineSamples: 5000},
		Samples: []contract.CanarySample{}, CaptureFailure: contract.CaptureAvailabilityPreferred}
	if err := env.AdminClient().Do(context.Background(), "PUT", "/v1/admin/targets/demo-web", cfg, nil); err != nil {
		t.Fatal(err)
	}
	for _, g := range []contract.GrantSpec{
		{Principal: env.Principals["reader"].PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapRawRead}, Constraints: grantConstraints()},
		{Principal: env.Principals["defender"].PrincipalID, Targets: []string{"demo-web"}, Capabilities: []string{contract.CapActionPreview, contract.CapRequestDeny}, Modes: []string{contract.ModeEnforce}, Constraints: grantConstraints()},
	} {
		if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants", g, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func grantConstraints() contract.GrantConstraints {
	return contract.GrantConstraints{MaxDurationSeconds: 3600, MaxConcurrentActions: 5, MaxActionsPerHour: 50, MaxImpactFraction: 1,
		OnInsufficientBaseline: "allow", MinEvidenceDurability: contract.DurabilityLocalDurable, MaxEvidenceAgeSeconds: 3600, MaxPredicateConditions: 4}
}

// EC-07: a request whose suspicious query is visible in its head escalates,
// and its sealed response prefix is retrievable over the authorized API,
// while the server-sent event stream is still open; finalization revises
// the transaction without duplicating findings.
func TestOpenStreamEvidenceIsPublishedWhileOpen(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Listeners: v2Listener})
	liveGrants(t, env)
	q := url.QueryEscape("1' OR '1'='1")
	req, _ := http.NewRequest("GET", env.GatewayURL()+"/events?count=16&interval_ms=300&q="+q, nil)
	req.Header.Set(markerHeader, "live-sse")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	requestID := resp.Header.Get("Sentry-Request-Id")
	br := bufio.NewReader(resp.Body)
	var received bytes.Buffer
	readEvents := func(n int) {
		for i := 0; i < n; i++ {
			for {
				line, err := br.ReadString('\n')
				received.WriteString(line)
				if err != nil {
					t.Fatal(err)
				}
				if line == "\n" {
					break
				}
			}
		}
	}
	readEvents(4)

	// While open: an escalation names the open-stage record.
	var esc contract.EscalationEventData
	env.WaitFor("escalation while open", 10*time.Second, func() bool {
		for _, ev := range env.Events(contract.EventEscalationRaised) {
			json.Unmarshal(ev.Data, &esc)
			return true
		}
		return false
	})
	escalatedAfter := time.Since(start)
	recs := liveRecords(t, env, requestID)
	if len(recs) == 0 || recs[0].Stage() != contract.StageOpen || recs[0].HTTP.Response.Status != 200 || recs[0].Completeness.Status != contract.CompletenessIncomplete {
		t.Fatalf("first live record %+v", recs[0])
	}
	// The transaction manifest and a verified prefix, over the API.
	var view contract.TransactionView
	env.WaitFor("committed response segments", 10*time.Second, func() bool {
		code, body := apiGet(t, env, "defender", "/v1/transactions/"+requestID+"?target=demo-web")
		json.Unmarshal(body, &view)
		return code == 200 && view.State == "open" && len(view.Parts) > 0 && view.Parts[0].ContiguousBytes > 0
	})
	part := view.Parts[0]
	code, prefix := apiGet(t, env, "reader", fmt.Sprintf("/v1/transactions/%s/body/response_body?target=demo-web&length=%d", requestID, part.ContiguousBytes))
	if code != 200 || int64(len(prefix)) != part.ContiguousBytes || !bytes.HasPrefix(received.Bytes(), prefix[:min(len(prefix), received.Len())]) {
		t.Fatalf("prefix read %d: %d bytes, %q vs received %q", code, len(prefix), prefix, received.String())
	}
	if code, _ := apiGet(t, env, "defender", "/v1/transactions/"+requestID+"/body/response_body?target=demo-web"); code != 403 {
		t.Fatalf("raw transaction read without evidence.raw_read: %d", code)
	}
	if code, body := apiGet(t, env, "reader", fmt.Sprintf("/v1/transactions/%s/body/response_body?target=demo-web&offset=%d", requestID, part.ContiguousBytes+1<<20)); code != 416 || !strings.Contains(string(body), "range_not_committed") {
		t.Fatalf("read beyond the committed prefix: %d %s", code, body)
	}
	streamOpenAt := time.Since(start)

	// The rest of the stream, then finalization.
	rest, _ := io.ReadAll(br)
	received.Write(rest)
	env.WaitFor("transaction final", 10*time.Second, func() bool {
		_, body := apiGet(t, env, "defender", "/v1/transactions/"+requestID+"?target=demo-web")
		json.Unmarshal(body, &view)
		return view.State == "final"
	})
	final := recordByMarker(t, env, "live-sse")
	if final.HTTP.RequestID != requestID || len(final.HTTP.Segments) != 1 || final.HTTP.Response.Body.Retained != int64(received.Len()) || len(final.Blobs) != 0 {
		t.Fatalf("final record: segments %d retained %d received %d blobs %d", len(final.HTTP.Segments), final.HTTP.Response.Body.Retained, received.Len(), len(final.Blobs))
	}
	if got := env.Body(final.Identity.EvidenceID(), contract.PartResponseBody); !bytes.Equal(got, received.Bytes()) {
		t.Fatal("assembled response differs from what the client received")
	}
	// Each of its journal events names the request, and a transaction
	// record's event its stage and completeness, so a consumer can follow
	// the request once retention has removed the records themselves.
	var stages []string
	for _, ev := range env.Events(contract.EventObservationRecorded) {
		var d contract.ObservationEventData
		if err := json.Unmarshal(ev.Data, &d); err != nil {
			t.Fatal(err)
		}
		switch {
		case d.RequestID != requestID:
		case d.Kind == contract.KindStreamSegment && d.Stage == "":
			if len(stages) == 0 || stages[len(stages)-1] != "segment" {
				stages = append(stages, "segment")
			}
		case d.Stage == contract.StageFinal && d.Completeness != contract.CompletenessComplete:
			t.Fatalf("the final record's event says %q, the record is complete", d.Completeness)
		default:
			stages = append(stages, d.Kind+":"+d.Stage)
		}
	}
	if got := strings.Join(stages, ","); got != "http_transaction:open,segment,http_transaction:final" {
		t.Fatalf("journal events of request %s: %s", requestID, got)
	}
	// One incident, the SQL rule counted once for the whole transaction.
	var incidents contract.IncidentList
	_, body := apiGet(t, env, "defender", "/v1/incidents?target=demo-web")
	json.Unmarshal(body, &incidents)
	if len(incidents.Incidents) != 1 {
		t.Fatalf("incidents %+v", incidents)
	}
	var rev contract.IncidentRevision
	_, body = apiGet(t, env, "defender", "/v1/incidents/"+incidents.Incidents[0].IncidentID)
	json.Unmarshal(body, &rev)
	for _, s := range rev.Signals {
		if s.RuleID == "http.sql_injection" && s.Count != 1 {
			t.Fatalf("rule counted %d times for one transaction", s.Count)
		}
	}
	if !strings.Contains(strings.Join(rev.Uncertainties, ","), "transactions_still_open") {
		t.Fatalf("incident does not state it used open evidence: %v", rev.Uncertainties)
	}
	t.Logf("SSE: open-stage record escalated after %s (source observed -> escalation %d ms, local durable -> escalation %d ms); prefix of %d bytes read %s after start while open; stream lasted %s",
		escalatedAfter, esc.ObservedToEscMS, esc.DurableToEscMS, part.ContiguousBytes, streamOpenAt, time.Since(start))
}

// A slow upload is published in segments while it arrives: the committed
// request-body prefix is readable before the upload ends, and the final
// manifest accounts for every byte.
func TestLiveUploadSegments(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Listeners: v2Listener})
	liveGrants(t, env)
	pr, pw := io.Pipe()
	req, _ := http.NewRequest("POST", env.GatewayURL()+"/upload", pr)
	req.Header.Set(markerHeader, "live-upload")
	done := make(chan *http.Response, 1)
	go func() {
		resp, err := client.Do(req)
		if err != nil {
			t.Error(err)
		}
		done <- resp
	}()
	payload := randomBytes(1 << 20)
	for i := 0; i < 8; i++ {
		pw.Write(payload[i*(64<<10) : (i+1)*(64<<10)])
		time.Sleep(100 * time.Millisecond)
	}
	// Half sent: find the open transaction and read its committed prefix.
	var view contract.TransactionView
	var requestID string
	env.WaitFor("open upload transaction", 10*time.Second, func() bool {
		for _, ev := range env.Events(contract.EventObservationRecorded) {
			rec, _, _ := env.Store().RawRecord(ev.Subject.ID)
			if rec != nil && rec.Stage() == contract.StageOpen && rec.HTTP.Request.Headers[markerHeader] != nil && rec.HTTP.Request.Headers[markerHeader][0] == "live-upload" {
				requestID = rec.HTTP.RequestID
			}
		}
		if requestID == "" {
			return false
		}
		_, body := apiGet(t, env, "defender", "/v1/transactions/"+requestID+"?target=demo-web")
		json.Unmarshal(body, &view)
		return view.State == "open" && len(view.Parts) > 0 && view.Parts[0].ContiguousBytes >= 256<<10
	})
	code, prefix := apiGet(t, env, "reader", "/v1/transactions/"+requestID+"/body/request_body?target=demo-web")
	if code != 200 || len(prefix) < 256<<10 || !bytes.Equal(prefix, payload[:len(prefix)]) {
		t.Fatalf("open upload prefix %d: %d bytes", code, len(prefix))
	}
	for _, seg := range view.Parts[0].Segments {
		if seg.Length > contract.MaxSegmentBytes {
			t.Fatalf("segment of %d bytes exceeds the segment ceiling", seg.Length)
		}
	}
	pw.Write(payload[8*(64<<10):])
	pw.Close()
	resp := <-done
	resp.Body.Close()
	final := recordByMarker(t, env, "live-upload")
	var reqManifest *contract.PartManifest
	for i := range final.HTTP.Segments {
		if final.HTTP.Segments[i].Part == contract.PartRequestBody {
			reqManifest = &final.HTTP.Segments[i]
		}
	}
	if final.HTTP.Request.Body.Retained != 1<<20 || !final.HTTP.Request.Body.Complete || reqManifest == nil || reqManifest.Retained() != 1<<20 || len(reqManifest.Segments) < 2 {
		t.Fatalf("final upload record %+v manifest %+v", final.HTTP.Request.Body, reqManifest)
	}
	if !bytes.Equal(env.Body(final.Identity.EvidenceID(), contract.PartRequestBody), payload) {
		t.Fatal("assembled upload differs")
	}
	// Encrypted custody: the payload's bytes appear in no state file.
	env.StopGateway()
	needle := payload[4096 : 4096+32]
	for _, d := range []string{"platform-state", "gateway-state"} {
		filepath.Walk(filepath.Join(env.Dir, d), func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				if data, _ := os.ReadFile(p); bytes.Contains(data, needle) {
					t.Errorf("plaintext upload bytes in %s", p)
				}
			}
			return nil
		})
	}
}

// Citing open evidence needs a grant that permits it.
func TestOpenEvidenceNeedsGrantPermission(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Listeners: v2Listener})
	liveGrants(t, env)
	req, _ := http.NewRequest("GET", env.GatewayURL()+"/events?count=30&interval_ms=200", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	requestID := resp.Header.Get("Sentry-Request-Id")
	var openID string
	env.WaitFor("open record", 10*time.Second, func() bool {
		if e, _ := env.Store().Transaction("demo-web", requestID); e != nil {
			openID = e.OpenEvidenceID
		}
		return openID != ""
	})
	e := &enforcement{env: env, cite: openID}
	var grants contract.GrantList
	e.defender(t, "GET", "/v1/grants", nil, &grants)
	for _, g := range grants.Grants {
		if g.Has(contract.CapRequestDeny) {
			e.grant = g
		}
	}
	deny := &contract.RequestPredicate{Route: &contract.RouteSelector{RouteID: "upload"}}
	var preview contract.ImpactPreview
	e.defender(t, "POST", "/v1/actions/preview", contract.PreviewRequest{Type: contract.ActionRequestDeny, Target: "demo-web", Deny: deny}, &preview)
	act := func(g contract.Grant, key string) (int, []byte) {
		body, _ := json.Marshal(contract.ActionRequest{Format: contract.FormatActionRequest, Type: contract.ActionRequestDeny, Target: "demo-web", Mode: contract.ModeEnforce, DurationSeconds: 60,
			GrantID: g.GrantID, GrantRevision: g.Revision, PreviewID: preview.PreviewID, Citations: contract.Citations{EvidenceIDs: []string{openID}}, Reason: "open evidence", IdempotencyKey: key, Deny: deny, AgentName: "live", AgentVersion: "1"})
		r, _ := http.NewRequest("POST", env.PlatformURL()+"/v1/actions", bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+env.Tokens["defender"])
		r.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, data
	}
	if code, body := act(e.grant, "open-evidence-0001"); code == 201 || !strings.Contains(string(body), "evidence_not_final") {
		t.Fatalf("open evidence under a final-only grant: %d %s", code, body)
	}
	spec := e.grant.GrantSpec
	spec.Constraints.MinEvidenceFinality = "open"
	var g2 contract.Grant
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/grants/"+e.grant.GrantID+"/revisions", spec, &g2); err != nil {
		t.Fatal(err)
	}
	if code, body := act(g2, "open-evidence-0002"); code != 201 {
		t.Fatalf("open evidence under an open-permitting grant: %d %s", code, body)
	}
}

// Live publication keeps memory bounded: a 64 MiB upload streams through
// segment files and the publisher's bounded queue, not memory.
func TestLiveUploadMemoryIsBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("large transfer")
	}
	// No archive: the in-process S3 fixture would hold the archived
	// segment in the heap this test measures.
	env := testenv.Start(t, testenv.Options{Listeners: v2Listener, Archive: "none"})
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	peak := uint64(0)
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				if m.HeapInuse > peak {
					peak = m.HeapInuse
				}
			}
		}
	}()
	const size = 64 << 20
	req, _ := http.NewRequest("POST", env.GatewayURL()+"/upload", io.LimitReader(&fixturePattern{}, size))
	req.Header.Set(markerHeader, "live-big")
	req.ContentLength = size
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	close(stop)
	<-sampled
	rec := recordByMarker(t, env, "live-big")
	if rec.HTTP.Request.Body.Retained != size {
		t.Fatalf("retained %d", rec.HTTP.Request.Body.Retained)
	}
	growth := int64(peak) - int64(base.HeapInuse)
	t.Logf("64 MiB live upload: peak heap growth %.1f MiB, %d request-body segments", float64(growth)/(1<<20), len(rec.HTTP.Segments[0].Segments))
	if growth > 48<<20 {
		t.Fatalf("heap grew by %d MiB for a 64 MiB upload", growth>>20)
	}
}

// fixturePattern is an endless deterministic byte stream.
type fixturePattern struct{ n byte }

func (p *fixturePattern) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = p.n
		p.n = p.n*31 + 7
	}
	return len(b), nil
}
