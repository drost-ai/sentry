package q01bench

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestReviewSetupFailureCapturesBeforeReturningToCallerCleanup(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		_, _ = w.Write([]byte(`{"error":{"code":"unavailable","message":"private-response-secret"}}`))
	}))
	defer server.Close()
	logs := &testenv.SyncBuffer{}
	_, _ = logs.Write([]byte("before-caller-cleanup\n"))
	b := &bench{env: &testenv.Env{PlatformAddr: strings.TrimPrefix(server.URL, "http://"), AdminToken: "private-admin-token", PlatformLogs: logs}}
	dir := t.TempDir()
	if _, err := b.prepareOperators(dir, operatorAfterWarmup); err == nil {
		t.Fatal("injected first-call failure disappeared")
	}
	// This point is still before the caller stops load or invokes fixture cleanup.
	for _, name := range []string{"operator-setup.json", "operator-setup-failure-goroutines.txt", "operator-setup-failure-platform.log"} {
		if st, err := os.Stat(filepath.Join(dir, name)); err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("failure evidence absent before caller cleanup", name, err)
		}
	}
	_, _ = logs.Write([]byte("after-caller-cleanup\n"))
	raw, err := os.ReadFile(filepath.Join(dir, "operator-setup-failure-platform.log"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "before-caller-cleanup\n" {
		t.Fatal("captured log was delayed until caller cleanup", string(raw))
	}
	var record struct {
		Complete bool                `json:"complete"`
		Calls    []operatorSetupCall `json:"calls"`
	}
	raw, err = os.ReadFile(filepath.Join(dir, "operator-setup.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	if record.Complete || len(record.Calls) != 1 || record.Calls[0].Stage != "principal_create" || !record.Calls[0].Failed || record.Calls[0].Status != 503 || record.Calls[0].Remaining <= 29*time.Second || record.Calls[0].Remaining > 30*time.Second {
		t.Fatal("wiring changed setup budget or misidentified failing call", record)
	}
	trace, _ := json.Marshal(record.Calls)
	for _, secret := range []string{server.URL, "private-admin-token", "private-response-secret", "/v1/"} {
		if strings.Contains(string(trace), secret) {
			t.Fatal("fixed-label call trace contains request/error data", secret)
		}
	}
}

func TestReviewSetupSQLObserverBoundsStalledHandshakeWithoutStore(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	closed := make(chan time.Duration, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		start := time.Now()
		accepted <- c
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
		closed <- time.Since(start)
	}()
	_, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	// Only a standalone observer connection exists; no Platform or Store exists.
	b := &bench{env: &testenv.Env{PG: &pgtest.Database{Name: "review_fixture"}, PGServer: &pgtest.Server{Socket: "127.0.0.1", Port: port}}}
	done := make(chan error, 1)
	go func() { done <- b.operatorSetupFailure(t.TempDir()) }()
	var c net.Conn
	select {
	case c = <-accepted:
		defer c.Close()
	case <-time.After(10 * time.Second):
		t.Fatal("observer never attempted its independent connection")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stalled handshake unexpectedly succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("observer outlived its two-second SQL budget plus test slack")
	}
	select {
	case elapsed := <-closed:
		if elapsed < 1500*time.Millisecond || elapsed > 4*time.Second {
			t.Fatal("SQL handshake did not use its own bounded real deadline", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed-out observer retained its connection")
	}
}

func TestReviewSetupTempDirCaptureDoesNotSurviveTestCleanup(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		_, _ = w.Write([]byte(`{"error":{"code":"unavailable"}}`))
	}))
	defer server.Close()
	var files []string
	t.Run("same_directory_lifetime_as_aged_setup", func(t *testing.T) {
		dir := t.TempDir()
		b := &bench{env: &testenv.Env{PlatformAddr: strings.TrimPrefix(server.URL, "http://"), AdminToken: "private-admin-token"}}
		if _, err := b.prepareOperators(dir, operatorAfterWarmup); err == nil {
			t.Fatal("setup failure was not injected")
		}
		for _, name := range []string{"operator-setup.json", "operator-setup-failure-goroutines.txt"} {
			path := filepath.Join(dir, name)
			if _, err := os.Stat(path); err != nil {
				t.Fatal("capture missing before cleanup", err)
			}
			files = append(files, path)
		}
	})
	for _, path := range files {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("witness did not reproduce TempDir evidence removal", err)
		}
	}
	t.Log("failure_trace_and_stacks_present_before_cleanup=true retained_after_cleanup=false")
}
