package gateway

import (
	"encoding/json"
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
	handler := peak.wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		entered <- struct{}{}
		<-release
	}))
	for range 2 {
		go func() {
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil))
			finished <- struct{}{}
		}()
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
	if err != nil || json.Unmarshal(raw, &got) != nil || got.ObservedExchanges != 2 ||
		got.PeakOpenExchanges != 2 || got.PeakOpenHTTPConnections != 3 ||
		got.PeakObservedHTTPPerSecond < 1 || got.PeakObservedHTTPPerSecond > 2 ||
		got.ConnectionUnderflows != 0 || peak.active != 0 || peak.connections != 0 {
		t.Fatalf("wrong qualification peaks: %+v, %v", got, err)
	}
	if err := peak.close(dir); err == nil {
		t.Fatal("overwrote independent shutdown evidence")
	}
}
