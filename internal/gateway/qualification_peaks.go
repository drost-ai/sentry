package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/durable"
)

type qualificationPeaks struct {
	mu sync.Mutex

	report           qualificationPeakReport
	bucket           int64
	requestsInSecond uint64
	active           uint64
	connections      uint64
}

type qualificationPeakReport struct {
	Format                    string `json:"format"`
	Installation              string `json:"installation"`
	Target                    string `json:"target"`
	StartedUTCNS              int64  `json:"started_utc_ns"`
	StoppedUTCNS              int64  `json:"stopped_utc_ns"`
	ObservedExchanges         uint64 `json:"observed_exchanges"`
	PeakObservedHTTPPerSecond uint64 `json:"peak_observed_http_per_second"`
	PeakOpenExchanges         uint64 `json:"peak_open_exchanges"`
	PeakOpenHTTPConnections   uint64 `json:"peak_open_http_connections"`
	ClockRegressions          uint64 `json:"clock_regressions"`
	ConnectionUnderflows      uint64 `json:"connection_underflows"`
}

func (p *qualificationPeaks) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		second := time.Now().Unix()
		switch {
		case second > p.bucket:
			p.bucket, p.requestsInSecond = second, 0
		case second < p.bucket:
			p.report.ClockRegressions++
		}
		p.requestsInSecond++
		p.report.ObservedExchanges++
		p.active++
		p.report.PeakObservedHTTPPerSecond = max(p.report.PeakObservedHTTPPerSecond, p.requestsInSecond)
		p.report.PeakOpenExchanges = max(p.report.PeakOpenExchanges, p.active)
		p.mu.Unlock()
		defer func() {
			p.mu.Lock()
			p.active--
			p.mu.Unlock()
		}()
		next.ServeHTTP(w, r)
	})
}

func (p *qualificationPeaks) connection(state http.ConnState) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch state {
	case http.StateNew:
		p.connections++
		p.report.PeakOpenHTTPConnections = max(p.report.PeakOpenHTTPConnections, p.connections)
	case http.StateClosed, http.StateHijacked:
		if p.connections == 0 {
			p.report.ConnectionUnderflows++
		} else {
			p.connections--
		}
	}
}

func (p *qualificationPeaks) close(dir string) error {
	p.mu.Lock()
	report := p.report
	report.StoppedUTCNS = time.Now().UnixNano()
	p.mu.Unlock()

	data, err := json.Marshal(report)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "qualification-peaks.json")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if n, err := f.Write(append(data, '\n')); err != nil || n != len(data)+1 {
		return errors.Join(io.ErrShortWrite, err, f.Close())
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	return durable.SyncDirs([]string{dir})
}
