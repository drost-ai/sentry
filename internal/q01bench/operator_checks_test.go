package q01bench

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/drost-ai/sentry/internal/contract"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/apiclient"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestOperatorScheduleAccountsForEveryDueSlotAndCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{}`)
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "operator.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	op := &operatorRun{client: apiclient.New(server.URL, "test", nil), bodyClient: server.Client(), ledger: f, done: make(chan struct{}), held: make([]protectedEvidence, 32)}
	op.start(time.Now(), 5*time.Second, server.URL)
	// Cancellation must stop the schedule promptly, retain every unoffered slot
	// as an explicit failure, close the file, and join outstanding requests.
	time.Sleep(20 * time.Millisecond)
	started := time.Now()
	op.close()
	if time.Since(started) > time.Second {
		t.Fatal("operator cleanup blocked on the original window")
	}
	if len(op.entries) != 40 || op.result()["complete"] != false {
		t.Fatal(op.result())
	}
	seen := map[int]bool{}
	for _, entry := range op.entries {
		if seen[entry.Ordinal] {
			t.Fatal("duplicate schedule entry")
		}
		seen[entry.Ordinal] = true
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.Split(strings.TrimSpace(string(raw)), "\n")) != 40 {
		t.Fatal("unsealed operator outcomes missing")
	}
}

func TestOperatorBodyMustBeFullyConsumedAndMatchExactBytes(t *testing.T) {
	body := strings.Repeat("b", 4096)
	sum := sha256.Sum256([]byte(body))
	for _, which := range []string{"correct", "truncated", "wrong", "denied"} {
		t.Run(which, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch which {
				case "denied":
					w.WriteHeader(403)
				case "truncated":
					io.WriteString(w, body[:4000])
				case "wrong":
					io.WriteString(w, strings.Repeat("a", 4096))
				default:
					io.WriteString(w, body)
				}
			}))
			defer server.Close()
			op := &operatorRun{bodyClient: server.Client()}
			record := protectedEvidence{Part: "/body", BodySize: 4096, BodyDigest: hex.EncodeToString(sum[:])}
			err := op.readBody(context.Background(), &record, server.URL)
			if (err == nil) != (which == "correct") {
				t.Fatal("body verification result", err)
			}
		})
	}
}

func TestOperatorProfileConfigurationIsExplicit(t *testing.T) {
	t.Setenv("SENTRY_Q01_OPERATOR_PROFILE", "wrong")
	if _, err := loadConfig(); err == nil {
		t.Fatal("unknown operator workload accepted")
	}
	t.Setenv("SENTRY_Q01_OPERATOR_PROFILE", "reference-v1")
	cfg, err := loadConfig()
	if err != nil || cfg.OperatorProfile != "reference-v1" {
		t.Fatal(cfg, err)
	}
	raw, _ := json.Marshal(cfg)
	if !strings.Contains(string(raw), `"operator_profile":"reference-v1"`) {
		t.Fatal("profile missing from result configuration")
	}
}

func TestOperatorCaptureChecksEveryBodyAgainstVerifiedEnvelope(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(fmt.Sprint(corrupt), func(t *testing.T) {
			body := strings.Repeat("c", 4096)
			sum := sha256.Sum256([]byte(body))
			digest := hex.EncodeToString(sum[:])
			identity := contract.EvidenceIdentity{Installation: "fixture", Target: "fixture", Producer: "fixture", Epoch: "fixture", Sequence: 1}
			id := identity.EvidenceID()
			var bodies atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/access") {
					raw := contract.RawEvidence{EvidenceID: id, Verified: true, Record: contract.ProducerRecord{Identity: identity, Blobs: []contract.BlobRef{{Part: "request_body", SHA256: digest, Size: 4096}, {Part: "response_body", SHA256: digest, Size: 4096}}}, BodyURLs: []contract.BodyURL{{Part: "request_body", Path: "/v1/evidence/" + id + "/body/request_body", Size: 4096}, {Part: "response_body", Path: "/v1/evidence/" + id + "/body/response_body", Size: 4096}}}
					json.NewEncoder(w).Encode(raw)
					return
				}
				bodies.Add(1)
				if corrupt && strings.HasSuffix(r.URL.Path, "/response_body") {
					io.WriteString(w, strings.Repeat("d", 4096))
				} else {
					io.WriteString(w, body)
				}
			}))
			defer server.Close()
			op := &operatorRun{client: apiclient.New(server.URL, "test", nil), bodyClient: server.Client()}
			record := protectedEvidence{ID: id}
			err := op.capture(context.Background(), &record, server.URL)
			if (err != nil) != corrupt || bodies.Load() != 2 {
				t.Fatal("did not verify both request and response", corrupt, err, bodies.Load())
			}
			if !corrupt && len(record.Bodies) != 2 {
				t.Fatal(record)
			}
		})
	}
}

func TestOperatorCaptureKeepsSeparateRequestDeadlines(t *testing.T) {
	body := strings.Repeat("b", 4096)
	sum := sha256.Sum256([]byte(body))
	digest := hex.EncodeToString(sum[:])
	identity := contract.EvidenceIdentity{Installation: "fixture", Target: "fixture", Producer: "fixture", Epoch: "fixture", Sequence: 1}
	id := identity.EvidenceID()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1200 * time.Millisecond)
		if strings.HasSuffix(r.URL.Path, "/access") {
			json.NewEncoder(w).Encode(contract.RawEvidence{EvidenceID: id, Verified: true, Record: contract.ProducerRecord{Identity: identity, Blobs: []contract.BlobRef{{Part: "request_body", SHA256: digest, Size: 4096}, {Part: "response_body", SHA256: digest, Size: 4096}}}, BodyURLs: []contract.BodyURL{{Part: "request_body", Path: "/v1/evidence/" + id + "/body/request_body", Size: 4096}, {Part: "response_body", Path: "/v1/evidence/" + id + "/body/response_body", Size: 4096}}})
		} else {
			io.WriteString(w, body)
		}
	}))
	defer server.Close()
	op := &operatorRun{client: apiclient.New(server.URL, "test", nil), bodyClient: server.Client()}
	record := protectedEvidence{ID: id}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := op.capture(ctx, &record, server.URL); err != nil {
		t.Fatal("separate successful requests shared a deadline", err)
	}
	if time.Since(start) < 2400*time.Millisecond {
		t.Fatal("one of the distinct requests was skipped")
	}
}

func TestOperatorReleasedExpiryRequiresExplicitDeletionAndEveryBody(t *testing.T) {
	for _, mode := range []string{"expired", "never", "denied", "missing_copy", "body_still_present"} {
		t.Run(mode, func(t *testing.T) {
			var bodyCalls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				code := contract.ErrEvidenceExpired
				if strings.HasSuffix(r.URL.Path, "/access") {
					switch mode {
					case "never":
						io.WriteString(w, `{}`)
						return
					case "denied":
						code = contract.ErrRawReadNotGranted
					case "missing_copy":
						code = contract.ErrEvidenceMissing
					}
				} else {
					bodyCalls.Add(1)
					if mode == "body_still_present" {
						io.WriteString(w, `{}`)
						return
					}
				}
				w.WriteHeader(contract.StatusFor(code))
				json.NewEncoder(w).Encode(contract.ErrorBody{Error: contract.ErrorDetail{Code: code}})
			}))
			defer server.Close()
			op := &operatorRun{client: apiclient.New(server.URL, "test", nil)}
			ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
			defer cancel()
			n, err := op.waitRecordExpiry(ctx, server.URL, protectedEvidence{ID: "test", Bodies: []protectedBody{{Part: "request", Path: "/req"}, {Part: "response", Path: "/resp"}}})
			if mode == "expired" {
				if err != nil || n != 2 || bodyCalls.Load() != 2 {
					t.Fatal(n, err, bodyCalls.Load())
				}
			} else if err == nil {
				t.Fatal("non-expiry treated as deletion", mode)
			}
		})
	}
}

func TestOperatorPreservationRequiresActualRoutineExpiry(t *testing.T) {
	for _, mode := range []string{"preserved_only", "local_only", "both", "no_expiry"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			a := contract.CustodyAvailability{State: contract.AvailabilityAvailable, Sources: []string{contract.SourcePreserved}, ExpiredAt: &now}
			switch mode {
			case "local_only":
				a.LocalCopy = true
				a.Sources = []string{contract.SourceLocal}
			case "both":
				a.LocalCopy = true
				a.Sources = append(a.Sources, contract.SourceLocal)
			case "no_expiry":
				a.ExpiredAt = nil
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(contract.CustodyStatus{EvidenceID: "known", Availability: a})
			}))
			defer srv.Close()
			op := &operatorRun{client: apiclient.New(srv.URL, "test", nil), preserved: []protectedEvidence{{ID: "known"}}}
			err := op.verifyPreservedOnly(context.Background())
			if (err == nil) != (mode == "preserved_only") {
				t.Fatal(mode, err)
			}
		})
	}
}

// A reference run records the platform's routine expiry of each preserved
// record and the first explicit expiry answer of each released record.
func TestOperatorRecordsTheProtectionOrder(t *testing.T) {
	routine := time.Date(2026, 11, 15, 3, 35, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/custody") {
			json.NewEncoder(w).Encode(contract.CustodyStatus{EvidenceID: "kept", Availability: contract.CustodyAvailability{State: contract.AvailabilityAvailable, Sources: []string{contract.SourcePreserved}, ExpiredAt: &routine}})
			return
		}
		w.WriteHeader(contract.StatusFor(contract.ErrEvidenceExpired))
		json.NewEncoder(w).Encode(contract.ErrorBody{Error: contract.ErrorDetail{Code: contract.ErrEvidenceExpired}})
	}))
	defer srv.Close()
	op := &operatorRun{client: apiclient.New(srv.URL, "test", nil), preserved: []protectedEvidence{{ID: "kept"}},
		order: &protectionOrder{PreservedRoutineExpiry: map[string]time.Time{}, PreservedCheckedAt: map[string]time.Time{}, ExpiredObserved: map[string]time.Time{}}}
	before := time.Now()
	if err := op.verifyPreservedOnly(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := op.order.PreservedRoutineExpiry["kept"]; !got.Equal(routine) || op.order.PreservedCheckedAt["kept"].Before(before) {
		t.Fatalf("routine expiry %v checked %v", got, op.order.PreservedCheckedAt["kept"])
	}
	if _, err := op.waitRecordExpiry(context.Background(), srv.URL, protectedEvidence{ID: "gone"}); err != nil {
		t.Fatal(err)
	}
	first := op.order.ExpiredObserved["gone"]
	if first.Before(before) {
		t.Fatal("first expiry observation not recorded")
	}
	if _, err := op.waitRecordExpiry(context.Background(), srv.URL, protectedEvidence{ID: "gone"}); err != nil {
		t.Fatal(err)
	}
	if !op.order.ExpiredObserved["gone"].Equal(first) {
		t.Fatal("a later answer replaced the first expiry observation")
	}
	if op.result()["protection_order"] == nil {
		t.Fatal("protection order not exported")
	}
	plain := &operatorRun{client: apiclient.New(srv.URL, "test", nil), preserved: []protectedEvidence{{ID: "kept"}}}
	if err := plain.verifyPreservedOnly(context.Background()); err != nil || plain.result()["protection_order"] != nil {
		t.Fatal("a run outside the reference configuration exported a protection order", err)
	}
}

func TestOperatorReferenceRejectsConsistentlyOmittedResponse(t *testing.T) {
	body := strings.Repeat("q", 4096)
	sum := sha256.Sum256([]byte(body))
	digest := hex.EncodeToString(sum[:])
	identity := contract.EvidenceIdentity{Installation: "fixture", Target: "fixture", Producer: "fixture", Epoch: "fixture", Sequence: 1}
	id := identity.EvidenceID()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/access") {
			json.NewEncoder(w).Encode(contract.RawEvidence{EvidenceID: id, Verified: true, Record: contract.ProducerRecord{Identity: identity, Blobs: []contract.BlobRef{{Part: contract.PartRequestBody, SHA256: digest, Size: 4096}}}, BodyURLs: []contract.BodyURL{{Part: contract.PartRequestBody, Path: "/v1/evidence/" + id + "/body/request_body", Size: 4096}}})
			return
		}
		io.WriteString(w, body)
	}))
	defer srv.Close()
	op := &operatorRun{client: apiclient.New(srv.URL, "test", nil), bodyClient: srv.Client()}
	r := protectedEvidence{ID: id}
	if err := op.capture(context.Background(), &r, srv.URL); err == nil {
		t.Fatal("reference accepted consistently missing response body")
	}
}

func TestOperatorOutcomesMustMatchExactSelections(t *testing.T) {
	for _, got := range [][]string{{"a", "b"}, {"a", "a"}, {"a", "c"}, {"a"}} {
		err := exactOperatorIDs([]string{"a", "b"}, got)
		if (err == nil) != (len(got) == 2 && got[1] == "b") {
			t.Fatal(got, err)
		}
	}
	if err := exactOperatorIDs([]string{"a", "a"}, []string{"a", "a"}); err == nil {
		t.Fatal("duplicate selected identities accepted")
	}
}

func TestOperatorPermitWaitKeepsOriginalDeadlineAndFourInFlight(t *testing.T) {
	permits := make(chan struct{}, 4)
	for range 4 {
		permits <- struct{}{}
	}
	deadline := time.Now().Add(150 * time.Millisecond)
	result := make(chan error, 1)
	go func() { result <- acquireOperatorPermit(context.Background(), permits, deadline) }()
	select {
	case err := <-result:
		t.Fatal("fifth request admitted before permit", err)
	case <-time.After(20 * time.Millisecond):
	}
	<-permits
	if err := <-result; err != nil {
		t.Fatal("bounded queued slot was dropped", err)
	}
	if len(permits) != 4 {
		t.Fatal("in-flight ceiling changed", len(permits))
	}
	// With the four permits occupied, the ORIGINAL slot deadline must expire.
	if err := acquireOperatorPermit(context.Background(), permits, deadline); err != context.DeadlineExceeded {
		t.Fatal("queue rebased or ignored deadline", err)
	}
	if len(permits) != 4 {
		t.Fatal("expired slot leaked permit")
	}
}
func TestOperatorExpiredOrCancelledSlotCannotTakeReadyPermit(t *testing.T) {
	permits := make(chan struct{}, 4)
	for range 100 {
		if err := acquireOperatorPermit(context.Background(), permits, time.Now().Add(-time.Millisecond)); err != context.DeadlineExceeded {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := acquireOperatorPermit(ctx, permits, time.Now().Add(time.Second)); err != context.Canceled {
			t.Fatal(err)
		}
		if len(permits) != 0 {
			t.Fatal("invalid slot acquired a ready permit")
		}
	}
}

// Once offered input has stopped (a finite overload's quiet recovery), the
// active HTTP query reads the last 30 s of offered traffic, and it must
// still return observations; before that it reads the last 30 s.
func TestActiveQueryReadsTheLatestOfferedTraffic(t *testing.T) {
	var got []time.Time
	empty := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q contract.ObservationQuery
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil || q.Since == nil {
			t.Errorf("query %v %+v", err, q)
		}
		got = append(got, *q.Since)
		w.Header().Set("Content-Type", "application/json")
		if empty {
			io.WriteString(w, `{"observations":[]}`)
			return
		}
		fmt.Fprintf(w, `{"observations":[{"evidence_id":"ev1","target":%q}]}`, testenv.Target)
	}))
	defer srv.Close()
	op := &operatorRun{client: apiclient.New(srv.URL, "test", nil), held: make([]protectedEvidence, 32)}
	before := time.Now()
	if err := op.read(context.Background(), 0, srv.URL); err != nil {
		t.Fatal(err)
	}
	if d := before.Add(-30 * time.Second).Sub(got[0]); d > time.Second || d < -time.Second {
		t.Fatalf("active query since %s, want the last 30 s", got[0])
	}
	quiet := time.Now().Add(-40 * time.Second).UTC()
	op.inputQuietFrom(quiet)
	if err := op.read(context.Background(), 0, srv.URL); err != nil {
		t.Fatal(err)
	}
	if !got[1].Equal(quiet.Add(-30 * time.Second)) {
		t.Fatalf("active query since %s after input stopped at %s", got[1], quiet)
	}
	if op.result()["input_quiet_from"] != quiet {
		t.Fatalf("quiet start not exported: %v", op.result()["input_quiet_from"])
	}
	empty = true
	if err := op.read(context.Background(), 0, srv.URL); err == nil {
		t.Fatal("an empty answer for offered traffic passed")
	}
	var none *operatorRun
	none.inputQuietFrom(quiet) // a run without operators ignores it
}
