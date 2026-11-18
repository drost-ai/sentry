package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestObservingGatewayChild(t *testing.T) {
	path := os.Getenv("SENTRY_TEST_OBSERVING_CONFIG")
	if path == "" {
		t.Skip("owned process for the serving integration test")
	}
	if err := serve([]string{"-config", path}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
}

func observationCanary(t *testing.T, kind string) string {
	t.Helper()
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	return kind + "-" + hex.EncodeToString(random[:])
}

func startObservationProcess(t *testing.T, config, address, logPath string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestObservingGatewayChild$")
	cmd.Env = append(os.Environ(), "SENTRY_TEST_OBSERVING_CONFIG="+config)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		logFile.Close()
		t.Fatal(err)
	}
	logFile.Close()
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", address, 50*time.Millisecond)
		if err == nil {
			conn.Close()
			return cmd
		}
		time.Sleep(10 * time.Millisecond)
	}
	data, _ := os.ReadFile(logPath)
	t.Fatalf("observing gateway did not bind its socket: %s", data)
	return nil
}

func observationConfigFile(t *testing.T, dir, upstream string) (string, string, *testenv.PKI) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := ln.Addr().String()
	ln.Close()
	pki := testenv.NewPKI(t, filepath.Join(t.TempDir(), "pki"))
	cfg := gateway.Config{Format: gateway.ConfigFormatV2, Installation: "synthetic", Target: "sizing-target",
		Producer: "gateway", Activation: "observing", Observation: &gateway.ObservationConfig{ReportDir: "minutes", RouteID: "reviewed-upstream"},
		Upstream: upstream, CaptureFailurePolicy: contract.CaptureAvailabilityPreferred,
		PlatformURL: "http://127.0.0.1:1", StateDir: "spool", SpoolKeyFile: "absent-spool.key",
		ProducerTokenFile: "absent-producer.token", ExecutorTokenFile: "absent-executor.token", ProbeKeyFile: "absent-probe.key",
		Listeners: []gateway.ListenerConfig{{ID: "edge", Kind: contract.ListenerDirect, Listen: address,
			TLS: &gateway.TLSConfig{CertFile: pki.ServerCert, KeyFile: pki.ServerKey}}},
	}
	file := filepath.Join(dir, "gateway.json")
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return file, address, pki
}

func requireNoObservationCanaries(t *testing.T, dir string, needles []string) string {
	t.Helper()
	var match string
	err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.Type().IsRegular() || match != "" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, word := range needles {
			escaped, _ := json.Marshal(word)
			encodings := []string{word, url.QueryEscape(word), url.PathEscape(word), string(escaped[1 : len(escaped)-1]),
				base64.StdEncoding.EncodeToString([]byte(word)), base64.RawStdEncoding.EncodeToString([]byte(word)),
				base64.URLEncoding.EncodeToString([]byte(word)), base64.RawURLEncoding.EncodeToString([]byte(word))}
			for _, encoded := range encodings {
				if bytes.Contains(data, []byte(encoded)) {
					match = path
					return nil
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return match
}

type reportTestBucket struct {
	Exchanges         uint64     `json:"exchanges"`
	RequestBytes      uint64     `json:"request_bytes"`
	ResponseBytes     uint64     `json:"response_bytes"`
	FailedResponses   uint64     `json:"failed_responses"`
	RequestHistogram  [64]uint64 `json:"request_bytes_histogram"`
	ResponseHistogram [64]uint64 `json:"response_bytes_histogram"`
}

func readObservationProcessReports(t *testing.T, dir string) (uint64, [3][3]reportTestBucket) {
	t.Helper()
	var started uint64
	var totals [3][3]reportTestBucket
	files, err := filepath.Glob(filepath.Join(dir, "minutes", "minute-*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no observed gateway reports: %v", err)
	}
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var report struct {
			Format           string                 `json:"format"`
			Activation       string                 `json:"activation"`
			Minute           int64                  `json:"minute_start_unix"`
			RequestsBySecond [60]uint64             `json:"requests_by_second"`
			Buckets          [3][3]reportTestBucket `json:"buckets"`
		}
		if err := json.Unmarshal(raw, &report); err != nil {
			t.Fatal(err)
		}
		if report.Format != "drost.sentry.gateway-observation-minute.v1" || report.Activation != "observing" ||
			report.Minute <= 0 || report.Minute%60 != 0 {
			t.Fatal("report omitted its explicit gateway observation scope")
		}
		for _, count := range report.RequestsBySecond {
			started += count
		}
		for protocol, methods := range report.Buckets {
			for method, src := range methods {
				dst := &totals[protocol][method]
				dst.Exchanges += src.Exchanges
				dst.RequestBytes += src.RequestBytes
				dst.ResponseBytes += src.ResponseBytes
				dst.FailedResponses += src.FailedResponses
				for i, n := range src.RequestHistogram {
					dst.RequestHistogram[i] += n
				}
				for i, n := range src.ResponseHistogram {
					dst.ResponseHistogram[i] += n
				}
			}
		}
	}
	return started, totals
}

func TestGatewayObserveOnlyServeForwardsAndKeepsOnlyAggregates(t *testing.T) {
	dir := t.TempDir()
	requestPath := observationCanary(t, "path") + "<>"
	query := observationCanary(t, "query") + "?"
	credential := observationCanary(t, "bearer")
	cookie := observationCanary(t, "cookie")
	input := observationCanary(t, "request") + "\"<>"
	output := observationCanary(t, "response") + "\"<>"
	outputHeader := observationCanary(t, "response-header")
	requestUpgrade := observationCanary(t, "request-upgrade")
	responseUpgrade := observationCanary(t, "response-upgrade")
	idleResponse := observationCanary(t, "idle-response")
	needles := []string{requestPath, query, credential, cookie, input, output, outputHeader, requestUpgrade, responseUpgrade, idleResponse}
	sendIdle := make(chan struct{})
	idleClosed := make(chan error, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/idle" {
			conn, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				idleClosed <- err
				return
			}
			defer conn.Close()
			fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nX-Observation-Control: %s\r\n\r\n%s", len(output), outputHeader, output)
			if err := rw.Flush(); err != nil {
				idleClosed <- err
				return
			}
			<-sendIdle
			if _, err := io.WriteString(conn, idleResponse); err != nil {
				idleClosed <- err
				return
			}
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, err = conn.Read(make([]byte, 1))
			if err == io.EOF {
				err = nil
			}
			idleClosed <- err
			return
		}
		if req.URL.Path == "/fail" {
			if req.Header.Get("Upgrade") != requestUpgrade {
				t.Error("normal upstream upgrade request did not arrive")
			}
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", responseUpgrade)
			w.WriteHeader(http.StatusSwitchingProtocols)
			return
		}
		body, err := io.ReadAll(req.Body)
		expected := ""
		if req.Method == http.MethodPost {
			expected = input
		}
		if err != nil || string(body) != expected || req.URL.Path != "/"+requestPath || req.URL.Query().Get("q") != query ||
			req.Header.Get("Authorization") != "Bearer "+credential || req.Header.Get("Cookie") != "synthetic="+cookie {
			t.Error("upstream did not receive the exact forwarded synthetic inputs")
		}
		w.Header().Set("X-Observation-Control", outputHeader)
		io.WriteString(w, output)
	}))
	defer upstream.Close()

	config, address, pki := observationConfigFile(t, dir, upstream.URL)
	process := startObservationProcess(t, config, address, filepath.Join(dir, "gateway.log"))
	posture := []struct {
		protocol string
		method   string
		request  string
		error    bool
		idle     bool
	}{
		{"http/1.1", http.MethodPost, input, false, false},
		{"h2", http.MethodGet, "", false, false},
		{"http/1.1", http.MethodGet, "", true, false},
		{"http/1.1", http.MethodGet, "", false, true},
	}
	var expected [3][3]reportTestBucket
	for _, request := range posture {
		transport := &http.Transport{TLSClientConfig: pki.ClientConfig(request.protocol), ForceAttemptHTTP2: request.protocol == "h2"}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		target := "https://" + address + "/" + url.PathEscape(requestPath) + "?q=" + url.QueryEscape(query)
		if request.error {
			target = "https://" + address + "/fail"
		}
		if request.idle {
			target = "https://" + address + "/idle"
		}
		req, err := http.NewRequestWithContext(t.Context(), request.method, target, strings.NewReader(request.request))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+credential)
		req.Header.Set("Cookie", "synthetic="+cookie)
		if request.error {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", requestUpgrade)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		protocol, method := 0, 0
		if request.protocol == "h2" {
			protocol = 1
		}
		if request.method == http.MethodPost {
			method = 1
		}
		bucket := &expected[protocol][method]
		bucket.Exchanges++
		bucket.RequestBytes += uint64(len(request.request))
		bucket.ResponseBytes += uint64(len(payload))
		bucket.RequestHistogram[bits.Len(uint(len(request.request)))]++
		bucket.ResponseHistogram[bits.Len(uint(len(payload)))]++
		if request.error {
			if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("Sentry-Origin") != "sentry" ||
				bytes.Contains(payload, []byte(responseUpgrade)) {
				t.Fatal("unsupported upstream upgrade did not produce a safe gateway error")
			}
			bucket.FailedResponses++
		} else if resp.StatusCode != http.StatusOK || string(payload) != output || resp.Header.Get("X-Observation-Control") != outputHeader ||
			(protocol == 1) != (resp.ProtoMajor == 2) {
			t.Fatal("valid TLS offer did not retain response semantics")
		}
		if request.idle {
			close(sendIdle)
			select {
			case err := <-idleClosed:
				if err != nil {
					t.Fatalf("unsolicited upstream response control failed: %v", err)
				}
			case <-time.After(6 * time.Second):
				t.Fatal("upstream idle-response control did not finish")
			}
		}
	}
	if err := process.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- process.Wait() }()
	select {
	case err := <-waited:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		process.Process.Kill()
		<-waited
		t.Fatal("observing gateway did not shut down")
	}
	observationStarted, actual := readObservationProcessReports(t, dir)
	if observationStarted != uint64(len(posture)) || actual != expected {
		t.Fatalf("independent traffic and minute reports differ: requests %d exchanges %d request bytes %d response bytes %d",
			observationStarted, actual[0][1].Exchanges, actual[0][1].RequestBytes, actual[0][1].ResponseBytes)
	}
	if _, err := os.Stat(filepath.Join(dir, "spool")); !os.IsNotExist(err) {
		t.Fatalf("gateway opened capture state while observing: %v", err)
	}
	logData, err := os.ReadFile(filepath.Join(dir, "gateway.log"))
	if err != nil || !bytes.Contains(logData, []byte("gateway activation observing")) {
		t.Fatalf("explicit observing startup status missing: %v", err)
	}
	if path := requireNoObservationCanaries(t, dir, needles); path != "" {
		t.Fatalf("observation persisted synthetic request or response content at %s", filepath.Base(path))
	}
	// Plant encoded canaries on every surface the scan promises to visit.
	spool := filepath.Join(dir, "spool")
	if err := os.Mkdir(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	jsonEncoded, _ := json.Marshal(output)
	for _, plant := range []struct{ path, data string }{
		{filepath.Join(spool, "planted-object"), base64.StdEncoding.EncodeToString([]byte(input))},
		{filepath.Join(dir, "minutes", "planted-report"), string(jsonEncoded)},
		{filepath.Join(dir, "planted-error.log"), url.QueryEscape(query)},
	} {
		if err := os.WriteFile(plant.path, []byte(plant.data), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := requireNoObservationCanaries(t, dir, needles); got != plant.path {
			t.Fatalf("canary scanner missed %s", filepath.Base(plant.path))
		}
		if err := os.Remove(plant.path); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("G10 forwarded h1/h2 and exercised proxy failure; minute bytes/counts/histograms matched; spool absent, report and logs clean; planted spool/report/log bytes detected")
}

func TestGatewayObserveOnlyCrashLeavesNoCaptureState(t *testing.T) {
	dir := t.TempDir()
	payload := observationCanary(t, "crash")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, payload)
	}))
	defer upstream.Close()
	cfg, address, pki := observationConfigFile(t, dir, upstream.URL)
	process := startObservationProcess(t, cfg, address, filepath.Join(dir, "before-crash.log"))
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: pki.ClientConfig()}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	target := fmt.Sprintf("https://%s/%s", address, payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != payload {
		t.Fatal("synthetic payload did not arrive after forwarding")
	}
	if err := process.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := process.Wait(); err == nil {
		t.Fatal("expected owned gateway kill")
	}
	if _, err := os.Stat(filepath.Join(dir, "spool")); !os.IsNotExist(err) {
		t.Fatalf("gateway created capture state before the crash: %v", err)
	}
	if path := requireNoObservationCanaries(t, dir, []string{payload}); path != "" {
		t.Fatalf("crashed observing gateway persisted content at %s", filepath.Base(path))
	}
}
