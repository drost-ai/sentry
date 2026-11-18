package capture

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/spool"
	"github.com/drost-ai/sentry/internal/seal"
)

func runCompletionPolicyReplay(t *testing.T, policy string, expected, sent int, failure string) ([]byte, error, *spool.Pending, spool.Stats) {
	t.Helper()
	root := t.TempDir()
	key := filepath.Join(root, "key")
	if _, err := seal.GenerateKeyFile(key, "test"); err != nil {
		t.Fatal(err)
	}
	var failWrites atomic.Bool
	sp, err := spool.Open(spool.Options{Dir: filepath.Join(root, "spool"), KeyFile: key, Installation: "test-installation",
		Target: "test-target", Producer: "test-gateway", MaxBytes: 1 << 30, FailWrites: &failWrites})
	if err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { sp.Run(stop); close(done) }()
	defer func() { close(stop); <-done; sp.Close() }()
	sealed := filepath.Join(root, "spool", "sealed")
	mutated := make(chan error, 1)
	mw := New(Config{FailurePolicy: policy, DrainTimeout: time.Second,
		CapturePolicy: contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: policy}},
		sp, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(expected))
			w.WriteHeader(http.StatusOK)
			// This is after admission, when the original capture is
			// already attached to the upstream response.
			failWrites.Store(failure == "body")
			w.Write(bytes.Repeat([]byte("b"), sent))
			if failure == "publish" {
				err := os.Rename(sealed, sealed+"-unavailable")
				if err == nil {
					err = os.WriteFile(sealed, nil, 0600)
				}
				mutated <- err
			}
			http.NewResponseController(w).Flush()
		}), nil)
	server := httptest.NewServer(mw)
	defer server.Close()
	client := &http.Client{Timeout: 5 * time.Second}
	reply, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer reply.Body.Close()
	if reply.StatusCode != 200 || reply.ContentLength != -1 || len(reply.TransferEncoding) != 1 || reply.TransferEncoding[0] != "chunked" {
		t.Fatalf("fixture did not take the bounded H1 framing: %d %d %v", reply.StatusCode, reply.ContentLength, reply.TransferEncoding)
	}
	data, err := io.ReadAll(reply.Body)
	mw.Wait()
	if failure == "publish" {
		if err := <-mutated; err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(sealed); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(sealed+"-unavailable", sealed); err != nil {
			t.Fatal(err)
		}
	}
	record, readErr := sp.NextPending(0)
	if readErr != nil {
		t.Fatal(readErr)
	}
	return data, err, record, sp.Stats()
}

func TestCompletionGatePreservesCaptureFailurePolicies(t *testing.T) {
	for _, policy := range []string{contract.CaptureAvailabilityPreferred, contract.CaptureEvidenceRequired} {
		t.Run(policy, func(t *testing.T) {
			data, err, record, _ := runCompletionPolicyReplay(t, policy, 4096, 4096, "body")
			if len(data) != 4096 || record == nil || record.Record.Completeness.Status != contract.CompletenessIncomplete ||
				record.Record.HTTP.Response.Body.Termination != contract.TermCaptureFailed ||
				record.Record.HTTP.Response.Body.Forwarded != 4096 || record.Record.HTTP.Response.Body.Retained != 0 {
				t.Fatalf("failed body capture must leave truthful incomplete evidence: got %d err=%v", len(data), err)
			}
			if (err == nil) != (policy == contract.CaptureAvailabilityPreferred) {
				t.Fatalf("wrong completion after incomplete capture for %s: %v", policy, err)
			}
			data, err, record, stats := runCompletionPolicyReplay(t, policy, 4096, 4096, "publish")
			if len(data) != 4096 || record != nil || stats.GapTotals[spool.GapWriteErr].Requests != 1 {
				t.Fatalf("failed seal must record a gap without publishing the capture: got %d err=%v pending=%t gaps=%+v", len(data), err, record != nil, stats.GapTotals)
			}
			if (err == nil) != (policy == contract.CaptureAvailabilityPreferred) {
				t.Fatalf("wrong completion after failed seal for %s: %v", policy, err)
			}
		})
	}
}

func TestCompletionGateRejectsShortAndAllowsCompleteSmallResponses(t *testing.T) {
	data, err, record, _ := runCompletionPolicyReplay(t, contract.CaptureAvailabilityPreferred, 4096, 512, "none")
	if len(data) != 512 || err == nil || record == nil || record.Record.Completeness.Status != contract.CompletenessIncomplete ||
		record.Record.HTTP.Response.Body.Termination != contract.TermUpstreamError {
		t.Fatalf("short response must not have a successful wire ending: bytes=%d err=%v", len(data), err)
	}
	data, err, record, _ = runCompletionPolicyReplay(t, contract.CaptureAvailabilityPreferred, 512, 512, "none")
	if len(data) != 512 || err != nil || record == nil || record.Record.Completeness.Status != contract.CompletenessComplete ||
		record.Record.HTTP.Response.Body.Forwarded != 512 || record.Record.HTTP.Response.Body.Declared != 512 {
		t.Fatalf("complete small response lost its declaration, write count or framing: bytes=%d err=%v", len(data), err)
	}
}

func TestCompletionGateExclusions(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	for _, c := range []struct {
		name   string
		change func(*http.Request)
	}{
		{"HEAD", func(r *http.Request) { r.Method = http.MethodHead }},
		{"HTTP/1.0", func(r *http.Request) { r.ProtoMinor = 0 }},
		{"range", func(r *http.Request) { r.Header.Set("Range", "bytes=0-10") }},
		{"upgrade", func(r *http.Request) { r.Header.Set("Upgrade", "websocket") }},
		{"streamed request", func(r *http.Request) { r.ContentLength = -1 }},
		{"request trailer", func(r *http.Request) { r.Header.Set("Trailer", "X-Trace") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := request.Clone(request.Context())
			c.change(r)
			if completionProtocol(r, r.Header) != 0 {
				t.Fatal("request must retain its original response lifecycle")
			}
		})
	}
	for _, c := range []struct{ name, key, value string }{
		{"no body", "Content-Length", "0"}, {"unknown", "Content-Length", ""}, {"large", "Content-Length", "65536"},
		{"event stream", "Content-Type", "text/event-stream; charset=utf-8"},
		{"range", "Content-Range", "bytes 0-100/2048"}, {"trailer", "Trailer", "X-Trace"},
		{"streamed reply", "Transfer-Encoding", "chunked"}, {"upgrade", "Upgrade", "websocket"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := make(http.Header)
			h.Set("Content-Length", "1024")
			h.Set(c.key, c.value)
			if completionLength(h) != 0 {
				t.Fatal("response must retain its original framing")
			}
		})
	}
}
