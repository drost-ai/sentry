package gateway

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"math/bits"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/drost-ai/sentry/internal/durable"
)

type qualificationPeaks struct {
	mu sync.Mutex

	report            qualificationPeakReport
	bucket            int64
	minuteBucket      int64
	requestsInSecond  uint64
	bodyBytesInMinute uint64
	active            uint64
	connections       uint64
}

type qualificationPeakReport struct {
	Format                     string            `json:"format"`
	Installation               string            `json:"installation"`
	Target                     string            `json:"target"`
	StartedUTCNS               int64             `json:"started_utc_ns"`
	StoppedUTCNS               int64             `json:"stopped_utc_ns"`
	ObservedExchanges          uint64            `json:"observed_exchanges"`
	PeakObservedHTTPPerSecond  uint64            `json:"peak_observed_http_per_second"`
	PeakOpenExchanges          uint64            `json:"peak_open_exchanges"`
	PeakOpenHTTPConnections    uint64            `json:"peak_open_http_connections"`
	HTTPRequestBytes           uint64            `json:"http_request_bytes,omitempty"`
	HTTPResponseBytes          uint64            `json:"http_response_bytes,omitempty"`
	PeakHTTPBodyBytesPerMinute uint64            `json:"peak_http_body_bytes_per_minute,omitempty"`
	MaxRequestBodyBucket       int               `json:"max_request_body_bucket,omitempty"`
	MaxResponseBodyBucket      int               `json:"max_response_body_bucket,omitempty"`
	HTTPProtocols              map[string]uint64 `json:"http_protocols,omitempty"`
	HTTPMethods                map[string]uint64 `json:"http_methods,omitempty"`
	ClockRegressions           uint64            `json:"clock_regressions"`
	ConnectionUnderflows       uint64            `json:"connection_underflows"`
}

type qualificationPeakWriter struct {
	http.ResponseWriter
	bytes    uint64
	upgraded bool
}

func (w *qualificationPeakWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *qualificationPeakWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *qualificationPeakWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.upgraded = true
	}
	return conn, rw, err
}

func (w *qualificationPeakWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.bytes += uint64(n)
	return n, err
}

func peakProtocolName(protocol int) string {
	switch protocol {
	case 0:
		return "h1"
	case 1:
		return "h2"
	default:
		return "upgrade"
	}
}

func peakMethodName(method int) string {
	switch method {
	case 0:
		return "read"
	case 1:
		return "write"
	default:
		return "other"
	}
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

		var reqBody *observationRequest
		if r.Body != nil && r.Body != http.NoBody {
			orig := r.Body
			r = r.Clone(r.Context())
			reqBody = &observationRequest{ReadCloser: orig}
			r.Body = reqBody
		}
		pw := &qualificationPeakWriter{ResponseWriter: w}
		defer func() {
			var reqBytes uint64
			if reqBody != nil {
				reqBytes = reqBody.bytes.Load()
			}
			respBytes := pw.bytes
			completedMinute := time.Now().Unix() / 60 * 60
			protoKey := peakProtocolName(observationProtocol(r, pw.upgraded))
			methodKey := peakMethodName(observationMethod(r.Method))

			p.mu.Lock()
			p.active--
			if completedMinute > p.minuteBucket {
				p.minuteBucket, p.bodyBytesInMinute = completedMinute, 0
			}
			p.report.HTTPRequestBytes += reqBytes
			p.report.HTTPResponseBytes += respBytes
			p.bodyBytesInMinute += reqBytes + respBytes
			p.report.PeakHTTPBodyBytesPerMinute = max(p.report.PeakHTTPBodyBytesPerMinute, p.bodyBytesInMinute)
			p.report.MaxRequestBodyBucket = max(p.report.MaxRequestBodyBucket, min(bits.Len64(reqBytes), 63))
			p.report.MaxResponseBodyBucket = max(p.report.MaxResponseBodyBucket, min(bits.Len64(respBytes), 63))
			if p.report.HTTPProtocols == nil {
				p.report.HTTPProtocols = map[string]uint64{}
			}
			p.report.HTTPProtocols[protoKey]++
			if p.report.HTTPMethods == nil {
				p.report.HTTPMethods = map[string]uint64{}
			}
			p.report.HTTPMethods[methodKey]++
			p.mu.Unlock()
		}()
		next.ServeHTTP(pw, r)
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
