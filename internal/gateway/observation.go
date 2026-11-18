package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/bits"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/drost-ai/sentry/internal/durable"
	"github.com/drost-ai/sentry/internal/seal"
)

const (
	// ActivationObserving forwards with aggregate sizing observation only.
	ActivationObserving       = "observing"
	observationFormat         = "drost.sentry.gateway-observation-minute.v2"
	observationLegacyFormat   = "drost.sentry.gateway-observation-minute.v1"
	observationMinuteSlots    = 24 * 60
	observationLargeBodyBytes = 1 << 20
	observationHeartbeat      = time.Second
	observationMaxGap         = 2 * observationHeartbeat
)

// ObservationConfig defines the bounded local aggregate output of an
// observing gateway. The route is a configured label for the application,
// never assembled from request paths, hosts or headers.
type ObservationConfig struct {
	ReportDir string `json:"report_dir"`
	RouteID   string `json:"route_id,omitempty"`
}

type observationScope struct {
	Installation string `json:"installation"`
	Target       string `json:"target"`
	Route        string `json:"route_id"`
	ConfigSHA256 string `json:"config_sha256"`
}

type observationBucket struct {
	Exchanges          uint64     `json:"exchanges"`
	RequestBytes       uint64     `json:"request_bytes"`
	ResponseBytes      uint64     `json:"response_bytes"`
	RequestHistogram   [64]uint64 `json:"request_bytes_histogram"`
	ResponseHistogram  [64]uint64 `json:"response_bytes_histogram"`
	IncompleteRequests uint64     `json:"incomplete_requests"`
	FailedResponses    uint64     `json:"failed_responses"`
	Streaming          uint64     `json:"streaming_exchanges"`
	Large              uint64     `json:"large_exchanges"`
}

type observationMinute struct {
	Format           string           `json:"format"`
	Activation       string           `json:"activation"`
	Scope            observationScope `json:"scope"`
	Minute           int64            `json:"minute_start_unix"`
	RequestsBySecond [60]uint64       `json:"requests_by_second"`
	// First index h1, h2, upgrade. Second index read, write, other.
	Buckets                 [3][3]observationBucket `json:"buckets"`
	PeakOpenExchanges       uint64                  `json:"peak_open_exchanges"`
	PeakOpenHTTPConnections uint64                  `json:"peak_open_http_connections"`
	Partial                 bool                    `json:"partial"`
	HeartbeatGapNS          uint64                  `json:"heartbeat_gap_ns"`
	Sessions                uint64                  `json:"sessions"`
	PriorMissingMinutes     uint64                  `json:"prior_missing_minutes"`
	PriorDroppedReports     uint64                  `json:"prior_dropped_reports"`
	ClockRegressions        uint64                  `json:"clock_regressions"`
}

type observationRecorder struct {
	scope observationScope
	dir   string
	lock  *os.File
	log   *slog.Logger
	now   func() time.Time

	mu            sync.Mutex
	minute        observationMinute
	openExchanges uint64
	openHTTP      uint64
	dropped       uint64
	closed        bool
	lastSeen      time.Time
	reports       chan observationMinute
	stop          chan struct{}
	tickDone      chan struct{}
	writesDone    chan struct{}
	writeFailures atomic.Uint64
}

// ObservationConfigDigest is the binding used by the gateway minute scope.
func ObservationConfigDigest(cfg *Config) (string, error) {
	// Open applies transport and measurement defaults before it starts
	// the recorder. A plan computed from the rendered file binds the
	// same effective values.
	effective := *cfg
	effective.Limits.defaults()
	config, err := json.Marshal(&effective)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(config)
	return hex.EncodeToString(digest[:]), nil
}

func openObservation(cfg *Config, logger *slog.Logger, now func() time.Time) (*observationRecorder, error) {
	digest, err := ObservationConfigDigest(cfg)
	if err != nil {
		return nil, err
	}
	dir := cfg.Path(cfg.Observation.ReportDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := seal.CheckPrivateDir(dir); err != nil {
		return nil, err
	}
	fd, err := unix.Open(filepath.Join(dir, "observation.lock"), unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	lock := os.NewFile(uintptr(fd), "observation.lock")
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		lock.Close()
		return nil, errors.New("gateway observation lock must be an owner-only regular file")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("lock gateway observation directory: %w", err)
	}
	scope := observationScope{Installation: cfg.Installation, Target: cfg.Target, Route: cfg.Observation.RouteID,
		ConfigSHA256: digest}
	if scope.Route == "" {
		scope.Route = "upstream"
	}
	if err := ensureObservationScope(dir, scope); err != nil {
		lock.Close()
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	r := &observationRecorder{scope: scope, dir: dir, lock: lock, log: logger, now: now,
		reports: make(chan observationMinute, 2), stop: make(chan struct{}), tickDone: make(chan struct{}), writesDone: make(chan struct{})}
	started := now()
	r.minute = r.startMinute(started.Unix()/60*60, true)
	r.lastSeen = started
	go r.tick()
	go r.writeReports()
	return r, nil
}

func (r *observationRecorder) startMinute(minute int64, partial bool) observationMinute {
	return observationMinute{Format: observationFormat, Activation: ActivationObserving,
		Scope: r.scope, Minute: minute, Partial: partial, Sessions: 1, PeakOpenExchanges: r.openExchanges,
		PeakOpenHTTPConnections: r.openHTTP}
}

// advance returns the time used to bucket traffic. A backwards wall clock
// cannot reopen a sealed minute, so those events stay in the last known
// bucket and the report is marked partial.
func (r *observationRecorder) advance(at time.Time) time.Time {
	last := r.lastSeen
	wallGap := at.Round(0).Sub(last.Round(0))
	if wallGap < 0 {
		r.minute.ClockRegressions++
		r.minute.Partial = true
		return last
	}
	r.lastSeen = at
	minute := at.Unix() / 60 * 60
	// Use both clocks so either a wall-clock jump or a stalled observer
	// with a corrected wall clock can invalidate coverage.
	gap := wallGap > observationMaxGap || at.Sub(last) > observationMaxGap
	if minute == r.minute.Minute {
		if gap {
			r.minute.markHeartbeatGap(wallGap)
		}
		return at
	}
	previous := r.minute
	if gap {
		previous.markHeartbeatGap(time.Unix(previous.Minute+60, 0).Sub(last))
	}
	select {
	case r.reports <- previous:
	default:
		r.dropped++
	}
	r.minute = r.startMinute(minute, false)
	if gap {
		if withinMinute := at.Sub(time.Unix(minute, 0)); withinMinute > 0 {
			r.minute.markHeartbeatGap(withinMinute)
		}
	}
	r.minute.PriorMissingMinutes = uint64((minute-previous.Minute)/60 - 1)
	r.minute.PriorDroppedReports = r.dropped
	return at
}

func (m *observationMinute) markHeartbeatGap(elapsed time.Duration) {
	m.Partial = true
	m.HeartbeatGapNS += uint64(elapsed)
}

func (r *observationRecorder) tick() {
	defer close(r.tickDone)
	ticker := time.NewTicker(observationHeartbeat)
	defer ticker.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-ticker.C:
			r.mu.Lock()
			r.advance(r.now())
			r.mu.Unlock()
		}
	}
}

func (r *observationRecorder) writeReports() {
	defer close(r.writesDone)
	for report := range r.reports {
		report.PriorDroppedReports += r.writeFailures.Load()
		if err := writeObservationMinute(r.dir, report); err != nil {
			r.writeFailures.Add(1)
			r.log.Warn("gateway observation minute could not be written")
		}
	}
}

func (r *observationRecorder) close() error {
	close(r.stop)
	<-r.tickDone
	r.mu.Lock()
	r.advance(r.now())
	r.closed = true
	r.minute.Partial = true
	r.minute.PriorDroppedReports = r.dropped
	final := r.minute
	r.mu.Unlock()
	r.reports <- final
	close(r.reports)
	<-r.writesDone
	err := r.lock.Close()
	if r.dropped != 0 || r.writeFailures.Load() != 0 {
		err = errors.Join(err, errors.New("gateway observation lost one or more minute reports"))
	}
	return err
}

func (r *observationRecorder) connection(state http.ConnState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	if state == http.StateNew {
		r.advance(r.now())
		r.openHTTP++
		r.minute.PeakOpenHTTPConnections = max(r.minute.PeakOpenHTTPConnections, r.openHTTP)
	} else if (state == http.StateClosed || state == http.StateHijacked) && r.openHTTP > 0 {
		r.advance(r.now())
		r.openHTTP--
	}
}

func (r *observationRecorder) begin() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	at := r.advance(r.now())
	r.openExchanges++
	r.minute.PeakOpenExchanges = max(r.minute.PeakOpenExchanges, r.openExchanges)
	r.minute.RequestsBySecond[at.UTC().Second()]++
}

func (r *observationRecorder) complete(req *http.Request, observation *observationExchange) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.advance(r.now())
	r.openExchanges--
	bucket := &r.minute.Buckets[observationProtocol(req, observation.upgraded)][observationMethod(req.Method)]
	input, output := observation.request.bytes.Load(), observation.response
	bucket.Exchanges++
	bucket.RequestBytes += input
	bucket.ResponseBytes += output
	bucket.RequestHistogram[min(bits.Len64(input), 63)]++
	bucket.ResponseHistogram[min(bits.Len64(output), 63)]++
	if !observation.request.eof.Load() && (req.ContentLength < 0 || uint64(req.ContentLength) != input) {
		bucket.IncompleteRequests++
	}
	if observation.failed || observation.status >= 500 {
		bucket.FailedResponses++
	}
	if req.ContentLength < 0 || observation.streaming || observation.upgraded {
		bucket.Streaming++
	}
	if max(input, output) > observationLargeBodyBytes {
		bucket.Large++
	}
}

func observationProtocol(req *http.Request, upgraded bool) int {
	if upgraded {
		return 2
	}
	if req.ProtoMajor == 2 {
		return 1
	}
	return 0
}

func observationMethod(method string) int {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return 0
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return 1
	default:
		return 2
	}
}

func ensureObservationScope(dir string, scope observationScope) error {
	path := filepath.Join(dir, "scope.json")
	var existing observationScope
	err := readObservationFile(path, &existing)
	if errors.Is(err, os.ErrNotExist) {
		return replaceObservationFile(dir, path, scope)
	}
	if err != nil {
		return err
	}
	if existing != scope {
		return errors.New("gateway observation directory belongs to a different configured observation scope")
	}
	return nil
}

func writeObservationMinute(dir string, current observationMinute) error {
	slot := current.Minute / 60 % observationMinuteSlots
	if slot < 0 {
		slot += observationMinuteSlots
	}
	path := filepath.Join(dir, fmt.Sprintf("minute-%04d.json", slot))
	var existing observationMinute
	if err := readObservationFile(path, &existing); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		if (existing.Format != observationFormat && existing.Format != observationLegacyFormat) || existing.Activation != ActivationObserving ||
			existing.Scope != current.Scope || existing.Minute > current.Minute {
			return errors.New("gateway observation minute slot has incompatible scope or clock")
		}
		if existing.Minute == current.Minute {
			current.merge(existing)
		}
	}
	return replaceObservationFile(dir, path, current)
}

func (m *observationMinute) merge(old observationMinute) {
	m.Partial = true
	m.Sessions += old.Sessions
	m.HeartbeatGapNS += old.HeartbeatGapNS
	m.PeakOpenExchanges = max(m.PeakOpenExchanges, old.PeakOpenExchanges)
	m.PeakOpenHTTPConnections = max(m.PeakOpenHTTPConnections, old.PeakOpenHTTPConnections)
	m.PriorMissingMinutes += old.PriorMissingMinutes
	m.PriorDroppedReports += old.PriorDroppedReports
	m.ClockRegressions += old.ClockRegressions
	for i, count := range old.RequestsBySecond {
		m.RequestsBySecond[i] += count
	}
	for protocol, methods := range old.Buckets {
		for method, counts := range methods {
			dst := &m.Buckets[protocol][method]
			dst.Exchanges += counts.Exchanges
			dst.RequestBytes += counts.RequestBytes
			dst.ResponseBytes += counts.ResponseBytes
			dst.IncompleteRequests += counts.IncompleteRequests
			dst.FailedResponses += counts.FailedResponses
			dst.Streaming += counts.Streaming
			dst.Large += counts.Large
			for i, n := range counts.RequestHistogram {
				dst.RequestHistogram[i] += n
			}
			for i, n := range counts.ResponseHistogram {
				dst.ResponseHistogram[i] += n
			}
		}
	}
}

func readObservationFile(path string, dst any) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > 128<<10 {
		return errors.New("gateway observation input must be a bounded owner-only file")
	}
	dec := json.NewDecoder(io.LimitReader(file, 128<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var value json.RawMessage
	if dec.Decode(&value) != io.EOF {
		return errors.New("unexpected trailing gateway observation data")
	}
	return nil
}

func replaceObservationFile(dir, destination string, report any) error {
	tmp := filepath.Join(dir, "observation.pending")
	fd, err := unix.Open(tmp, unix.O_CREAT|unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), tmp)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("gateway observation staging file must be an owner-only regular file")
	}
	if err := file.Truncate(0); err != nil {
		return err
	}
	if err := json.NewEncoder(file).Encode(report); err != nil {
		return err
	}
	if err := durable.Push([]*os.File{file}); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, destination); err != nil {
		return err
	}
	return durable.SyncDirs([]string{dir})
}
