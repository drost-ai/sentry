package capture

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/spool"
	"github.com/drost-ai/sentry/internal/seal"
)

func completionSpool(t *testing.T, root string) *spool.Spool {
	t.Helper()
	sp, err := spool.Open(spool.Options{Dir: filepath.Join(root, "spool"), KeyFile: filepath.Join(root, "key"),
		Installation: "test-installation", Target: "test-target", Producer: "test-gateway", MaxBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func completionMiddleware(sp *spool.Spool, size int) *Middleware {
	return New(Config{FailurePolicy: contract.CaptureAvailabilityPreferred, DrainTimeout: time.Second, Live: &spool.LiveConfig{},
		CapturePolicy: contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: contract.CaptureAvailabilityPreferred}},
		sp, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Length", strconv.Itoa(size))
			w.WriteHeader(http.StatusOK)
			w.Write(bytes.Repeat([]byte("a"), size))
			http.NewResponseController(w).Flush()
		}), nil)
}

type completionChildAddress struct {
	URL         string
	Certificate []byte
}

func TestCompletionBoundaryChild(t *testing.T) {
	mode := os.Getenv("SENTRY_COMPLETION_CHILD")
	if mode == "" {
		t.Skip("owned child process for the durability boundary test")
	}
	size, err := strconv.Atoi(os.Getenv("SENTRY_COMPLETION_SIZE"))
	if err != nil {
		t.Fatal(err)
	}
	sp := completionSpool(t, os.Getenv("SENTRY_COMPLETION_ROOT"))
	mw := completionMiddleware(sp, size)
	switch mode {
	case "before":
		// Preserve the process-crash stage before the sealer can publish.
	case "after":
		stop := make(chan struct{})
		go sp.Run(stop)
		mw.OnSealed = func(_ uint64, _ *contract.ProducerRecord) {
			fmt.Fprintln(os.Stdout, "sealed")
			select {}
		}
	default:
		t.Fatal("invalid crash stage")
	}
	server := httptest.NewUnstartedServer(mw)
	server.EnableHTTP2 = os.Getenv("SENTRY_COMPLETION_H2") == "yes"
	var cert []byte
	if server.EnableHTTP2 {
		server.StartTLS()
		cert = server.Certificate().Raw
	} else {
		server.Start()
	}
	if err := json.NewEncoder(os.Stdout).Encode(completionChildAddress{URL: server.URL, Certificate: cert}); err != nil {
		t.Fatal(err)
	}
	select {}
}

func TestFixedResponseCrashBoundary(t *testing.T) {
	for _, c := range []struct {
		name string
		mode string
		h2   bool
		size int
	}{
		{"h1-before-seal", "before", false, 4096},
		{"h1-after-seal", "after", false, 4096},
		{"h1-small-before-seal", "before", false, 512},
		{"h2-before-seal", "before", true, 4096},
		{"h2-after-seal", "after", true, 4096},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			if _, err := seal.GenerateKeyFile(filepath.Join(root, "key"), "test"); err != nil {
				t.Fatal(err)
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(exe, "-test.run=^TestCompletionBoundaryChild$")
			h2 := "no"
			if c.h2 {
				h2 = "yes"
			}
			cmd.Env = append(os.Environ(), "SENTRY_COMPLETION_CHILD="+c.mode, "SENTRY_COMPLETION_ROOT="+root,
				"SENTRY_COMPLETION_H2="+h2, "SENTRY_COMPLETION_SIZE="+strconv.Itoa(c.size))
			output, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			cmd.Stderr = os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					cmd.Process.Kill()
					cmd.Wait()
				}
			}()
			lines := make(chan string, 8)
			go func() {
				scan := bufio.NewScanner(output)
				for scan.Scan() {
					lines <- scan.Text()
				}
				close(lines)
			}()
			readLine := func() string {
				t.Helper()
				select {
				case line := <-lines:
					return line
				case <-time.After(5 * time.Second):
					t.Fatal("child did not reach its boundary")
					return ""
				}
			}
			var address completionChildAddress
			if err := json.Unmarshal([]byte(readLine()), &address); err != nil {
				t.Fatal(err)
			}
			transport := &http.Transport{ForceAttemptHTTP2: c.h2}
			if c.h2 {
				cert, err := x509.ParseCertificate(address.Certificate)
				if err != nil {
					t.Fatal(err)
				}
				pool := x509.NewCertPool()
				pool.AddCert(cert)
				transport.TLSClientConfig = &tls.Config{RootCAs: pool}
			}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
			reply, err := client.Post(address.URL, "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("r"), 4096)))
			if err != nil {
				t.Fatal(err)
			}
			defer reply.Body.Close()
			if reply.StatusCode != http.StatusOK || (reply.ProtoMajor == 2) != c.h2 {
				t.Fatalf("unexpected wire status/protocol: %d %s", reply.StatusCode, reply.Proto)
			}
			payload := make([]byte, c.size)
			if _, err := io.ReadFull(reply.Body, payload); err != nil || !bytes.Equal(payload, bytes.Repeat([]byte("a"), c.size)) {
				t.Fatalf("body before completion: %v", err)
			}
			if c.mode == "after" && readLine() != "sealed" {
				t.Fatal("child did not report a completed local durable seal")
			}
			end := make(chan error, 1)
			go func() { _, err := io.Copy(io.Discard, reply.Body); end <- err }()
			select {
			case err := <-end:
				t.Fatalf("wire completed before the boundary: err=%v", err)
			case <-time.After(150 * time.Millisecond):
			}
			if c.h2 {
				if reply.ContentLength != int64(c.size) || len(reply.TransferEncoding) != 0 {
					t.Fatalf("H2 declaration or framing changed: length=%d transfer=%v", reply.ContentLength, reply.TransferEncoding)
				}
			} else if reply.ContentLength != -1 || len(reply.TransferEncoding) != 1 || reply.TransferEncoding[0] != "chunked" {
				t.Fatalf("eligible H1 reply must be chunked: length=%d transfer=%v", reply.ContentLength, reply.TransferEncoding)
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Wait()
			select {
			case err := <-end:
				if err == nil {
					t.Fatal("a killed peer produced a successful EOF")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("client did not observe the killed peer")
			}
			reopened := completionSpool(t, root)
			defer reopened.Close()
			record, err := reopened.NextPending(0)
			if err != nil {
				t.Fatal(err)
			}
			if c.mode == "before" {
				if record != nil || reopened.Stats().GapRequests != 1 {
					t.Fatal("pre-seal crash must leave one abandoned capture")
				}
				return
			}
			if record == nil || record.Record.Completeness.Status != contract.CompletenessComplete || reopened.Stats().GapRequests != 0 {
				t.Fatal("post-seal crash must recover the complete capture without an abandoned gap")
			}
			body := record.Record.HTTP.Response.Body
			if body.Declared != int64(c.size) || body.Forwarded != int64(c.size) || body.Retained != int64(c.size) {
				t.Fatalf("wire bytes or upstream declaration changed: %+v", body)
			}
		})
	}
}
