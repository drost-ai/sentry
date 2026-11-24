package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestQualificationPeaksKeepGatewayRequestsAndConnectionsSeparate(t *testing.T) {
	peak := &qualificationPeaks{}
	for range 3 {
		peak.connection(http.StateNew)
		peak.connection(http.StateIdle)
	}
	entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	handler := peak.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		entered <- struct{}{}
		<-release
		_, _ = w.Write(bytes.Repeat([]byte("r"), 37898))
	}))
	for i := range 2 {
		go func(idx int) {
			var req *http.Request
			if idx == 0 {
				req = httptest.NewRequest(http.MethodGet, "/", nil)
				req.ProtoMajor = 2
			} else {
				req = httptest.NewRequest(http.MethodPost, "/api", bytes.NewReader(bytes.Repeat([]byte("q"), 1024)))
			}
			handler.ServeHTTP(httptest.NewRecorder(), req)
			finished <- struct{}{}
		}(i)
	}
	<-entered
	<-entered
	close(release)
	<-finished
	<-finished
	for range 3 {
		peak.connection(http.StateClosed)
	}
	dir := t.TempDir()
	if err := peak.close(dir); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "qualification-peaks.json"))
	var got qualificationPeakReport
	wantBody := uint64(1024 + 2*37898)
	if err != nil || json.Unmarshal(raw, &got) != nil || got.ObservedExchanges != 2 ||
		got.PeakOpenExchanges != 2 || got.PeakOpenHTTPConnections != 3 ||
		got.PeakObservedHTTPPerSecond < 1 || got.PeakObservedHTTPPerSecond > 2 ||
		got.HTTPRequestBytes != 1024 || got.HTTPResponseBytes != 2*37898 ||
		got.PeakHTTPBodyBytesPerMinute != wantBody ||
		got.MaxRequestBodyBucket != 11 || got.MaxResponseBodyBucket != 16 ||
		got.HTTPProtocols["h2"] != 1 || got.HTTPProtocols["h1"] != 1 ||
		got.HTTPMethods["read"] != 1 || got.HTTPMethods["write"] != 1 ||
		got.ConnectionUnderflows != 0 || peak.active != 0 || peak.connections != 0 {
		t.Fatalf("wrong qualification peaks: %+v, %v", got, err)
	}
	if err := peak.close(dir); err == nil {
		t.Fatal("overwrote independent shutdown evidence")
	}
}
