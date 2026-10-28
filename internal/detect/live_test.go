package detect_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/features"
	"github.com/drost-ai/sentry/internal/ingest"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
	"github.com/drost-ai/sentry/internal/work"
)

var client = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}

func get(t *testing.T, env *testenv.Env, path string, headers ...string) {
	t.Helper()
	req, _ := http.NewRequest("GET", env.GatewayURL()+path, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func escalations(env *testenv.Env) []contract.EscalationEventData {
	var out []contract.EscalationEventData
	for _, ev := range env.Events(contract.EventEscalationRaised) {
		var d contract.EscalationEventData
		json.Unmarshal(ev.Data, &d)
		out = append(out, d)
	}
	return out
}

func waitProcessed(t *testing.T, env *testenv.Env, observations int) {
	t.Helper()
	env.WaitObservations(observations, 15*time.Second)
	env.WaitFor("detector caught up", 15*time.Second, func() bool { return env.Platform.Detector.Lag() == 0 })
}

func incident(t *testing.T, env *testenv.Env, id string) contract.IncidentRevision {
	t.Helper()
	var rev contract.IncidentRevision
	env.Store().View(func(tx *store.Tx) error {
		var found bool
		var err error
		rev, found, err = detect.Current(tx, env.Platform.Detector, id)
		if err != nil || !found {
			t.Fatalf("incident %s: %v", id, err)
		}
		return nil
	})
	return rev
}

func TestLiveEscalationMaterialAndEnvelopeRevisions(t *testing.T) {
	// No archive: archive commitments would add envelope revisions
	// (covered by api TestIncidentAssuranceFollowsCustody).
	env := testenv.Start(t, testenv.Options{Archive: "none"})
	for _, p := range []string{"/", "/api/search?q=hello", "/api/items/1", "/healthz", "/api/search?q=o%27reilly"} {
		get(t, env, p)
	}
	waitProcessed(t, env, 5)
	if n := len(escalations(env)); n != 0 {
		t.Fatalf("benign traffic escalated %d times", n)
	}
	// Activity is queryable even though no rule fired.
	obs, _, _, err := env.Store().QueryObservations(store.ObservationScan{Target: testenv.Target, Limit: 50, ScanLimit: 100})
	if err != nil || len(obs) != 5 {
		t.Fatalf("observations without incidents: %d %v", len(obs), err)
	}

	get(t, env, "/api/diag?host=127.0.0.1;id")
	waitProcessed(t, env, 6)
	esc := escalations(env)
	if len(esc) != 1 || esc[0].Reason != "new_incident" || esc[0].Severity != "critical" || esc[0].Revision != 1 {
		ids := env.WaitObservations(6, time.Second)
		rec, _, _ := env.Store().RawRecord(ids[5])
		t.Logf("record uri %q status %d resp body %q", rec.HTTP.Request.RequestURI, rec.HTTP.Response.Status, env.Body(ids[5], contract.PartResponseBody))
		if len(esc) > 0 {
			t.Logf("incident %+v", incident(t, env, esc[0].IncidentID).Signals)
		}
		t.Fatalf("escalations %+v", esc)
	}
	t.Logf("observed->escalation %d ms, local_durable->escalation %d ms (archive %s)", esc[0].ObservedToEscMS, esc[0].DurableToEscMS, esc[0].Archive)
	rev := incident(t, env, esc[0].IncidentID)
	if v := contract.ValidateDocument(rev); len(v) > 0 {
		t.Fatalf("incident schema: %v", v)
	}
	if strings.Join(rev.Classes, ",") != "attempt,consequence" || rev.Archive != contract.ArchiveLocalOnly {
		t.Fatalf("incident classes %v", rev.Classes)
	}
	if !strings.Contains(strings.Join(rev.Uncertainties, ","), "not_proof_of_execution") || len(rev.UnavailablePlane) == 0 {
		t.Fatalf("uncertainties %v", rev.Uncertainties)
	}

	// Repeats of the same behavior are envelope-only: no new escalation.
	for i := 0; i < 3; i++ {
		get(t, env, "/api/diag?host=127.0.0.1;id")
	}
	waitProcessed(t, env, 9)
	rev2 := incident(t, env, esc[0].IncidentID)
	if rev2.Revision != 1 || rev2.EnvelopeRevision != 4 || rev2.EvidenceCount != 4 || len(escalations(env)) != 1 {
		t.Fatalf("envelope update: revision %d envelope %d evidence %d escalations %d", rev2.Revision, rev2.EnvelopeRevision, rev2.EvidenceCount, len(escalations(env)))
	}
	// A new rule is material.
	get(t, env, "/api/search?q="+url.QueryEscape("1 UNION SELECT password FROM users"))
	waitProcessed(t, env, 10)
	esc = escalations(env)
	if len(esc) != 2 || esc[1].Reason != "new_rule" || esc[1].Revision != 2 || esc[1].IncidentID != esc[0].IncidentID {
		t.Fatalf("material escalation %+v", esc)
	}
	// Exact revision 1 is immutable; current is revision 2.
	env.Store().View(func(tx *store.Tx) error {
		r1, found, _ := detect.Revision(tx, esc[0].IncidentID, 1)
		if !found || r1.Revision != 1 || len(r1.Signals) != 2 {
			t.Fatalf("revision 1: %+v", r1)
		}
		return nil
	})
}

func TestReflectionAndScannerBursts(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	get(t, env, "/api/echo?msg="+url.QueryEscape("uid=0(root) gid=0(root)"))
	waitProcessed(t, env, 1)
	if n := len(escalations(env)); n != 0 {
		t.Fatalf("reflected marker escalated %d times", n)
	}
	for i := 0; i < 12; i++ {
		get(t, env, fmt.Sprintf("/nonexistent-%d", i))
	}
	waitProcessed(t, env, 13)
	esc := escalations(env)
	if len(esc) != 1 || esc[0].Severity != "low" {
		t.Fatalf("scanner escalation %+v", esc)
	}
	rev := incident(t, env, esc[0].IncidentID)
	if len(rev.Signals) != 1 || rev.Signals[0].RuleID != "http.scanner_burst" || rev.Signals[0].Class != contract.ClassReconnaissance {
		t.Fatalf("scanner incident %+v", rev.Signals)
	}
	// Reflection now annotates the existing incident without changing the
	// assessment of a consequence.
	get(t, env, "/api/echo?msg="+url.QueryEscape("uid=0(root) gid=0(root)"))
	waitProcessed(t, env, 14)
	rev = incident(t, env, esc[0].IncidentID)
	for _, c := range rev.Classes {
		if c == contract.ClassConsequence {
			t.Fatal("reflection produced a consequence")
		}
	}
}

func TestProjectionsKeepSeededSecretsOut(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	secrets := []string{"QSECRET5521", "HSECRET9033", "CSECRET1188"}
	get(t, env, "/api/diag?host=1.1.1.1;id&token="+secrets[0], "Authorization", "Bearer "+secrets[1], "Cookie", "session="+secrets[2])
	waitProcessed(t, env, 1)
	ids := env.WaitObservations(1, time.Second)
	var feats contract.RequestFeatures
	env.Store().View(func(tx *store.Tx) error {
		feats, _, _ = features.Get(tx, ids[0])
		return nil
	})
	if v := contract.ValidateDocument(feats); len(v) > 0 {
		t.Fatalf("features schema: %v", v)
	}
	docs := []any{feats, incident(t, env, escalations(env)[0].IncidentID)}
	obs, _, _ := env.Store().Observation(ids[0])
	docs = append(docs, obs)
	for _, doc := range docs {
		data, _ := json.Marshal(doc)
		for _, s := range secrets {
			if bytes.Contains(data, []byte(s)) {
				t.Fatalf("projection leaks %s: %s", s, data)
			}
		}
	}
	// Headers are named with value handles; no value disclosed for
	// non-allowlisted headers.
	found := map[string]contract.FieldFeature{}
	for _, h := range feats.Headers {
		found[h.Name] = h
	}
	if auth := found["authorization"]; auth.ValueHandle == "" || auth.Value != "" || auth.Shape.Length != len("Bearer "+secrets[1]) {
		t.Fatalf("authorization feature %+v", auth)
	}
	var token contract.FieldFeature
	for _, q := range feats.Query {
		if q.Name == "token" {
			token = q
		}
	}
	if !feats.QueryDeterminate == false || token.ValueHandle != "" {
		// A ';' makes the canonical query indeterminate: no parameters are
		// projected rather than guessed.
	}
	if feats.QueryDeterminate {
		t.Fatal("query with ';' must be indeterminate")
	}
	// Handles resolve only on their own target.
	env.Store().View(func(tx *store.Tx) error {
		r, ok, err := features.Resolve(tx, testenv.Target, found["authorization"].ValueHandle)
		if err != nil || !ok || r.Value != "Bearer "+secrets[1] || r.Kind != features.KindHeaderValue {
			t.Fatalf("resolve: %+v %v %v", r, ok, err)
		}
		if _, ok, _ := features.Resolve(tx, "other-web", found["authorization"].ValueHandle); ok {
			t.Fatal("handle resolved across targets")
		}
		return nil
	})
	if h1, h2 := features.Handle(env.Store().Key(), "demo-web", "header_value", "x", "v"), features.Handle(env.Store().Key(), "other-web", "header_value", "x", "v"); h1 == h2 {
		t.Fatal("handles are not target-scoped")
	}
}

// replayRecord builds a gateway-shaped record with fixed identity.
type replayItem struct {
	uri      string
	reqBody  string
	respBody string
	status   int
}

func replayStore(t *testing.T, keyFile string, items []replayItem, splitAt int) map[string]string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "state")
	os.Mkdir(dir, 0o700)
	clock := time.Date(2026, 10, 24, 20, 0, 0, 0, time.UTC)
	open := func() (*store.Store, *ingest.Service, *detect.Detector) {
		st, err := store.Open(store.Options{Dir: dir, KeyFile: keyFile, Installation: "local-test", Clock: func() time.Time { return clock }})
		if err != nil {
			t.Fatal(err)
		}
		ing := ingest.New(st, nil)
		ing.AddExtender(features.Extender)
		return st, ing, detect.New(st, nil)
	}
	st, ing, det := open()
	b := store.ProducerBinding{Principal: "pr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Target: "demo-web", Producer: "gw-1"}
	epoch := "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	st.RegisterEpoch(b, epoch)
	for i, it := range items {
		if i == splitAt {
			// Restart in the middle of the stream.
			for {
				if n, _ := det.ProcessAvailable(); n == 0 {
					break
				}
			}
			st.Close()
			st, ing, det = open()
		}
		at := clock.Add(time.Duration(i) * time.Second)
		rec := &contract.ProducerRecord{
			Format: contract.FormatProducerRecord, Identity: contract.EvidenceIdentity{Installation: "local-test", Target: "demo-web", Producer: "gw-1", Epoch: epoch, Sequence: uint64(i + 1)},
			Kind: contract.KindHTTPTransaction, CapturePolicy: contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: contract.CaptureAvailabilityPreferred, Digest: strings.Repeat("0", 64)},
			ObservedAt: at, CompletedAt: at, SealedAt: at, Completeness: contract.Completeness{Status: contract.CompletenessComplete},
			HTTP: &contract.HTTPTransaction{
				ClientIdentity: contract.ClientIdentity{Method: "direct", TrustRule: "direct-edge-v1", IP: "192.0.2.7"},
				Connection:     contract.Connection{PeerIP: "192.0.2.7"},
				Request:        contract.HTTPRequest{Method: "GET", Scheme: "http", RequestURI: it.uri, Headers: map[string][]string{"User-Agent": {"replay"}}, Body: body(t, st, b, epoch, i+1, contract.PartRequestBody, it.reqBody)},
				Response:       contract.HTTPResponse{Status: it.status, Origin: contract.OriginUpstream, Headers: map[string][]string{}, Body: body(t, st, b, epoch, i+1, contract.PartResponseBody, it.respBody)},
				Decision:       contract.PolicyDecision{Disposition: contract.DispositionForwarded, Canonicalization: contract.CanonicalizationVersion},
			},
			Blobs: []contract.BlobRef{},
		}
		for _, acct := range []contract.BodyAccounting{rec.HTTP.Request.Body, rec.HTTP.Response.Body} {
			if acct.Retained > 0 {
				rec.Blobs = append(rec.Blobs, contract.BlobRef{Part: acct.Part, SHA256: acct.SHA256, Size: acct.Retained})
			}
		}
		if _, err := st.CommitRecord(b, rec, ing.Project); err != nil {
			t.Fatal(err)
		}
	}
	for {
		if n, _ := det.ProcessAvailable(); n == 0 {
			break
		}
	}
	out := map[string]string{}
	st.View(func(tx *store.Tx) error {
		list, _ := detect.List(tx, "demo-web", 100)
		for _, inc := range list {
			for r := 1; r <= inc.CurrentRevision; r++ {
				rev, _, _ := detect.Revision(tx, inc.IncidentID, r)
				out[fmt.Sprintf("%s/%d", inc.IncidentID, r)] = rev.Digest
			}
		}
		return nil
	})
	events, _, _, _, _ := st.ReadEvents(0, 1<<20, 1<<20, func(e *contract.Event) bool { return e.Type == contract.EventEscalationRaised })
	out["escalations"] = fmt.Sprint(len(events))
	st.Close()
	return out
}

func body(t *testing.T, st *store.Store, b store.ProducerBinding, epoch string, seq int, part, content string) contract.BodyAccounting {
	acct := contract.BodyAccounting{Declared: int64(len(content)), Received: int64(len(content)), Forwarded: int64(len(content)), Retained: int64(len(content)), Complete: true, Termination: contract.TermEOF}
	if content == "" {
		acct.Termination = contract.TermNoBody
		return acct
	}
	sum := sha256.Sum256([]byte(content))
	acct.SHA256, acct.Part = hex.EncodeToString(sum[:]), part
	if _, err := st.StageBlob(b, epoch, uint64(seq), part, acct.SHA256, strings.NewReader(content)); err != nil {
		t.Fatal(err)
	}
	return acct
}

func TestDeterministicReplayAndRestartStability(t *testing.T) {
	items := []replayItem{
		{"/", "", "home", 200},
		{"/api/diag?host=10.0.0.1;id", "", "uid=33(www-data) gid=33(www-data)\n", 200},
		{"/api/search?q=hello", "", "{}", 200},
		{"/api/diag?host=10.0.0.1;id", "", "uid=33(www-data) gid=33(www-data)\n", 200},
		{"/download?file=../../etc/passwd", "", "root:x:0:0:root:/root:/bin/sh\n", 200},
		{"/login", "user=admin' OR '1'='1", "denied", 401},
		{"/api/echo?msg=uid%3D0(root)+gid%3D0(root)", "", "uid=0(root) gid=0(root)", 200},
	}
	for i := 0; i < 12; i++ {
		items = append(items, replayItem{fmt.Sprintf("/missing/%d", i), "", "", 404})
	}
	// Match handles are HMACs under the installation key, so a replay uses
	// the same key file.
	keyFile := filepath.Join(t.TempDir(), "installation.key")
	seal.GenerateKeyFile(keyFile, "test")
	uninterrupted := replayStore(t, keyFile, items, -1)
	again := replayStore(t, keyFile, items, -1)
	restarted := replayStore(t, keyFile, items, 4)
	keys := make([]string, 0, len(uninterrupted))
	for k := range uninterrupted {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	t.Logf("replay produced %s escalations and %d incident revisions", uninterrupted["escalations"], len(keys)-1)
	if len(keys) < 4 {
		t.Fatalf("expected several revisions, got %v", uninterrupted)
	}
	for _, k := range keys {
		if uninterrupted[k] != again[k] {
			t.Errorf("%s: replay digest differs", k)
		}
		if uninterrupted[k] != restarted[k] {
			t.Errorf("%s: restart changed the result (%s vs %s)", k, uninterrupted[k], restarted[k])
		}
	}
	if len(restarted) != len(uninterrupted) {
		t.Fatalf("restart produced %d entries, uninterrupted %d", len(restarted), len(uninterrupted))
	}
}

// E03-A10 (SC-04): one detector is active. A second detector in the same
// process waits while the first holds the lease; once it takes the role
// over (the first stalled past its lease), the first can no longer commit
// incidents, escalations or its checkpoint, and every observation is
// processed exactly once.
func TestStalledDetectorIsFencedAfterTakeover(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "state")
	os.Mkdir(dir, 0o700)
	keyFile := filepath.Join(root, "k")
	seal.GenerateKeyFile(keyFile, "test")
	clock := time.Date(2026, 10, 26, 20, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	st, err := store.Open(store.Options{Dir: dir, KeyFile: keyFile, Installation: "local-test", Clock: now})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ing := ingest.New(st, nil)
	b := store.ProducerBinding{Principal: "pr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Target: "demo-web", Producer: "gw-1"}
	epoch := "bbbbbbbbbbbbbbbbbbbbbbbbbb"
	st.RegisterEpoch(b, epoch)
	commit := func(seq int) {
		at := now()
		rec := &contract.ProducerRecord{
			Format: contract.FormatProducerRecord, Identity: contract.EvidenceIdentity{Installation: "local-test", Target: "demo-web", Producer: "gw-1", Epoch: epoch, Sequence: uint64(seq)},
			Kind: contract.KindHTTPTransaction, CapturePolicy: contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: contract.CaptureAvailabilityPreferred, Digest: strings.Repeat("0", 64)},
			ObservedAt: at, CompletedAt: at, SealedAt: at, Completeness: contract.Completeness{Status: contract.CompletenessComplete},
			HTTP: &contract.HTTPTransaction{
				ClientIdentity: contract.ClientIdentity{Method: "direct", TrustRule: "direct-edge-v1", IP: "192.0.2.9"},
				Connection:     contract.Connection{PeerIP: "192.0.2.9"},
				Request:        contract.HTTPRequest{Method: "GET", Scheme: "http", RequestURI: "/download?file=../../etc/passwd", Headers: map[string][]string{}, Body: body(t, st, b, epoch, seq, contract.PartRequestBody, "")},
				Response:       contract.HTTPResponse{Status: 200, Origin: contract.OriginUpstream, Headers: map[string][]string{}, Body: body(t, st, b, epoch, seq, contract.PartResponseBody, "")},
				Decision:       contract.PolicyDecision{Disposition: contract.DispositionForwarded, Canonicalization: contract.CanonicalizationVersion},
			},
			Blobs: []contract.BlobRef{},
		}
		if _, err := st.CommitRecord(b, rec, ing.Project); err != nil {
			t.Fatal(err)
		}
	}
	checkpoint := func() uint64 {
		var cp uint64
		st.View(func(tx *store.Tx) error { cp = tx.Checkpoint("detector"); return nil })
		return cp
	}
	first, second := detect.New(st, nil), detect.New(st, nil)
	commit(1)
	if n, err := first.ProcessAvailable(); err != nil || n == 0 {
		t.Fatalf("first detector: %d %v", n, err)
	}
	commit(2)
	if _, err := second.ProcessAvailable(); !errors.Is(err, work.ErrLeaseHeld) {
		t.Fatalf("second detector ran while the first held the lease: %v", err)
	}
	mu.Lock()
	clock = clock.Add(detect.LeaseTTL + time.Second) // the first stalls past its lease
	mu.Unlock()
	if n, err := second.ProcessAvailable(); err != nil || n == 0 {
		t.Fatalf("second detector after the first's lease expired: %d %v", n, err)
	}
	cp := checkpoint()
	commit(3)
	if n, err := first.ProcessAvailable(); !errors.Is(err, work.ErrLeaseLost) || n != 0 {
		t.Fatalf("stalled detector committed after the takeover: %d %v", n, err)
	}
	if checkpoint() != cp {
		t.Fatal("stalled detector moved the checkpoint")
	}
	if n, err := second.ProcessAvailable(); err != nil || n == 0 {
		t.Fatalf("current detector: %d %v", n, err)
	}
	for n := 1; n > 0; {
		n, _ = second.ProcessAvailable() // past the detector's own events
	}
	if checkpoint() != st.JournalHead() {
		t.Fatalf("checkpoint %d head %d", checkpoint(), st.JournalHead())
	}
}
