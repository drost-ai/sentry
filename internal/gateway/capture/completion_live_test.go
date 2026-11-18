package capture

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/spool"
	"github.com/drost-ai/sentry/internal/seal"
)

func waitForCompletionTestStage(t *testing.T, sp *spool.Spool, after uint64, stage string) *spool.Pending {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		r, err := sp.NextPending(after)
		if err != nil {
			t.Fatal(err)
		}
		if r != nil {
			after = r.Seq
			if r.Record.HTTP != nil && r.Record.HTTP.Stage == stage {
				return r
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no durable %s stage", stage)
	return nil
}

func TestCompletionGatePreservesLivePublication(t *testing.T) {
	for _, c := range []struct {
		name        string
		h2          bool
		alreadyLive bool
	}{
		{"h1-open-before-headers", false, true},
		{"h2-open-before-headers", true, true},
		{"h1-open-after-headers", false, false},
		{"h2-open-after-headers", true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			if _, err := seal.GenerateKeyFile(filepath.Join(root, "key"), "test"); err != nil {
				t.Fatal(err)
			}
			sp := completionSpool(t, root)
			stopping, done := make(chan struct{}), make(chan struct{})
			go func() { sp.Run(stopping); close(done) }()
			defer func() { close(stopping); <-done; sp.Close() }()
			began, proceed := make(chan struct{}), make(chan struct{})
			var once sync.Once
			release := func() { once.Do(func() { close(proceed) }) }
			body := bytes.Repeat([]byte("a"), 4096)
			m := New(Config{FailurePolicy: contract.CaptureAvailabilityPreferred, DrainTimeout: time.Second,
				CapturePolicy: contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: contract.CaptureAvailabilityPreferred},
				Live:          &spool.LiveConfig{After: 70 * time.Millisecond, SegmentInterval: 20 * time.Millisecond}}, sp,
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					io.Copy(io.Discard, r.Body)
					close(began)
					if c.alreadyLive {
						<-proceed
					}
					w.Header().Set("Content-Length", "4096")
					w.WriteHeader(http.StatusOK)
					w.Write(body[:1024])
					http.NewResponseController(w).Flush()
					if !c.alreadyLive {
						<-proceed
					}
					w.Write(body[1024:])
					http.NewResponseController(w).Flush()
				}), nil)
			server := httptest.NewUnstartedServer(m)
			server.EnableHTTP2 = c.h2
			if c.h2 {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer func() { release(); server.Close(); m.Wait() }()
			type response struct {
				http *http.Response
				err  error
			}
			responses := make(chan response, 1)
			client := server.Client()
			client.Timeout = 5 * time.Second
			go func() {
				reply, err := client.Post(server.URL, "application/octet-stream", bytes.NewReader(body))
				responses <- response{reply, err}
			}()
			select {
			case <-began:
			case <-time.After(time.Second):
				t.Fatal("upstream handler did not start")
			}
			readReply := func() *http.Response {
				t.Helper()
				select {
				case r := <-responses:
					if r.err != nil {
						t.Fatal(r.err)
					}
					return r.http
				case <-time.After(time.Second):
					t.Fatal("response headers did not arrive")
					return nil
				}
			}
			var reply *http.Response
			var prefix []byte
			if !c.alreadyLive {
				reply = readReply()
				defer reply.Body.Close()
				prefix = make([]byte, 1024)
				if _, err := io.ReadFull(reply.Body, prefix); err != nil || !bytes.Equal(prefix, body[:1024]) {
					t.Fatalf("body prefix must flush during ongoing capture: %v", err)
				}
			}
			open := waitForCompletionTestStage(t, sp, 0, contract.StageOpen)
			if open.Record.HTTP.RequestID == "" {
				t.Fatal("open stage lacks transaction identity")
			}
			release()
			if c.alreadyLive {
				reply = readReply()
				defer reply.Body.Close()
			}
			if (reply.ProtoMajor == 2) != c.h2 {
				t.Fatalf("wrong protocol: %s", reply.Proto)
			}
			if c.h2 || c.alreadyLive {
				if reply.ContentLength != 4096 || len(reply.TransferEncoding) != 0 {
					t.Fatalf("unexpected live or H2 framing: %v %v", reply.ContentLength, reply.TransferEncoding)
				}
			} else if reply.ContentLength != -1 || len(reply.TransferEncoding) != 1 || reply.TransferEncoding[0] != "chunked" {
				t.Fatal("a live transition after headers must keep the already-committed H1 framing")
			}
			suffix, err := io.ReadAll(reply.Body)
			if err != nil || !bytes.Equal(append(prefix, suffix...), body) {
				t.Fatalf("live payload changed: %v", err)
			}
			final := waitForCompletionTestStage(t, sp, open.Seq, contract.StageFinal)
			h := final.Record.HTTP
			if h.RequestID != open.Record.HTTP.RequestID || h.Response.Body.Declared != 4096 ||
				h.Response.Body.Forwarded != 4096 || len(h.Segments) == 0 || final.Record.Completeness.Status != contract.CompletenessComplete {
				t.Fatal("live open, segments and final record did not preserve the response accounting")
			}
		})
	}
}
