package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/durable"
	"github.com/drost-ai/sentry/internal/seal"
)

const (
	maxObservationTargets   = 32
	observationSlots        = 24 * 60
	observationFormat       = "drost.sentry.sensor-observation-minute.v2"
	observationLegacyFormat = "drost.sentry.sensor-observation-minute.v1"
	observationTimeBasis    = "counted_at_utc"
	maxObservationFile      = 1 << 20
	coverageObserved        = "observed"
	coverageMissing         = "missing"
	coverageUnavailable     = "unavailable"
	fileSourceFreshness     = 2 * time.Second
)

type sensorObservationScope struct {
	Installation string `json:"installation"`
	Cluster      string `json:"cluster"`
	NodeUID      string `json:"node_uid,omitempty"`
	ConfigSHA256 string `json:"config_sha256"`
}

type sensorObservationCount struct {
	Kind             string     `json:"kind"`
	Events           uint64     `json:"events"`
	LogBytes         uint64     `json:"log_bytes"`
	EventsBySecond   [60]uint64 `json:"events_by_second"`
	LogBytesBySecond [60]uint64 `json:"log_bytes_by_second"`
}

func (c *sensorObservationCount) add(second int, events, logBytes uint64) {
	c.Events += events
	c.LogBytes += logBytes
	c.EventsBySecond[second] += events
	c.LogBytesBySecond[second] += logBytes
}

type sensorObservationSource struct {
	Target        string                   `json:"target"`
	Plane         string                   `json:"plane"`
	Source        string                   `json:"source"`
	Coverage      string                   `json:"coverage"`
	Indeterminate bool                     `json:"indeterminate"`
	Counts        []sensorObservationCount `json:"counts"`
}

type sensorObservationMinute struct {
	Format              string                    `json:"format"`
	Activation          string                    `json:"activation"`
	Scope               sensorObservationScope    `json:"scope"`
	Minute              int64                     `json:"minute_start_unix"`
	TimeBasis           string                    `json:"time_basis"`
	TimingUnknown       bool                      `json:"timing_unknown"`
	Sessions            uint64                    `json:"sessions"`
	Partial             bool                      `json:"partial"`
	PriorMissingMinutes uint64                    `json:"prior_missing_minutes"`
	PriorDroppedReports uint64                    `json:"prior_dropped_reports"`
	Sources             []sensorObservationSource `json:"sources"`
}

type observationSourceState struct {
	coverage string
	until    time.Time
}

func (s observationSourceState) at(at time.Time) string {
	if s.coverage == coverageObserved && !s.until.IsZero() && at.After(s.until) {
		return coverageUnavailable
	}
	return s.coverage
}

type sensorObservation struct {
	dir     string
	lock    *os.File
	scope   sensorObservationScope
	started time.Time
	clock   func() time.Time
	log     *slog.Logger

	buckets map[string]map[string]int // configured target and plane only
	sources []sensorObservationSource
	states  map[string]observationSourceState
	ready   map[string]bool

	mu        sync.Mutex
	last      time.Time
	minute    sensorObservationMinute
	dropped   uint64
	closed    bool
	closeOnce sync.Once
	closeErr  error
	pending   chan sensorObservationMinute
	finished  chan struct{}
	failures  atomic.Uint64
}

func observationSource(cfg *Config, plane string) (string, bool) {
	switch plane {
	case contract.PlaneProcess, contract.PlaneFile, contract.PlaneFlow:
		return "tetragon", cfg.Tetragon != nil
	case contract.PlaneLog:
		return "sentry-cri", cfg.CRI != nil
	case contract.PlaneAudit:
		if cfg.Audit != nil && cfg.Audit.CloudWatch != nil {
			return "sentry-cloudwatch", true
		}
		return "sentry-audit", cfg.Audit != nil
	default:
		return "sentry-inventory", cfg.Scope != ScopeCluster
	}
}

func openSensorObservation(a *Agent, log *slog.Logger) (*sensorObservation, error) {
	cfg := a.cfg
	dir, err := filepath.Abs(cfg.Observation.ReportDir)
	if err != nil {
		return nil, err
	}
	// Resolve existing parents before creating reports. In particular, a
	// report directory reached through a symlink must not open the outbox.
	dir, err = physicalObservationPath(dir)
	if err != nil {
		return nil, err
	}
	if cfg.StateDir != "" {
		spoolDir, err := filepath.Abs(filepath.Join(cfg.StateDir, "spool"))
		if err != nil {
			return nil, err
		}
		spoolDir, err = physicalObservationPath(spoolDir)
		if err != nil {
			return nil, err
		}
		if dir == spoolDir || strings.HasPrefix(dir, spoolDir+string(filepath.Separator)) {
			return nil, errors.New("sensor observation report directory overlaps the existing outbox")
		}
	}
	// A deployment may omit the unused StateDir when switching modes.
	// Recognize an existing sensor outbox without opening its database.
	for ancestor := dir; ; ancestor = filepath.Dir(ancestor) {
		if _, err := os.Lstat(filepath.Join(ancestor, "spool.db")); err == nil {
			return nil, errors.New("sensor observation report directory overlaps the existing outbox")
		}
		if ancestor == filepath.Dir(ancestor) {
			break
		}
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := seal.CheckPrivateDir(dir); err != nil {
		return nil, err
	}
	lock, err := privateObservationFile(filepath.Join(dir, "observation.lock"), unix.O_CREAT|unix.O_RDWR)
	if err != nil {
		return nil, err
	}
	defer func() {
		if lock != nil {
			lock.Close()
		}
	}()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, fmt.Errorf("lock sensor observation directory: %w", err)
	}
	config, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	digest := sha256.New()
	digest.Write(config)
	digest.Write([]byte(a.policyRev))
	scope := sensorObservationScope{Installation: cfg.Installation, Cluster: a.cluster,
		NodeUID: a.nodeUID, ConfigSHA256: hex.EncodeToString(digest.Sum(nil))}
	var previous sensorObservationScope
	switch err := readSensorObservation(filepath.Join(dir, "scope.json"), &previous); {
	case errors.Is(err, os.ErrNotExist):
		if err := writeSensorObservation(dir, "scope.json", scope); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	case previous != scope:
		return nil, errors.New("sensor observation directory belongs to another configured scope")
	}
	now := a.clock()
	o := &sensorObservation{dir: dir, lock: lock, scope: scope, started: now, clock: a.clock, last: now, log: log,
		buckets: map[string]map[string]int{}, states: map[string]observationSourceState{}, ready: map[string]bool{},
		pending: make(chan sensorObservationMinute, 2), finished: make(chan struct{})}
	for _, plane := range contract.SensorPlanes {
		_, configured := observationSource(cfg, plane)
		coverage := coverageUnavailable
		if !configured {
			coverage = coverageMissing
		}
		o.states[plane] = observationSourceState{coverage: coverage}
	}
	for _, target := range a.targets {
		o.buckets[target.cfg.Target] = map[string]int{}
		for _, plane := range contract.SensorPlanes {
			if !target.planes[plane] {
				continue
			}
			source, _ := observationSource(cfg, plane)
			entry := sensorObservationSource{Target: target.cfg.Target, Plane: plane, Source: source}
			for _, kind := range contract.SensorKinds {
				if (&contract.SensorRecord{Kind: kind}).Plane() == plane {
					entry.Counts = append(entry.Counts, sensorObservationCount{Kind: kind})
				}
			}
			o.buckets[target.cfg.Target][plane] = len(o.sources)
			o.sources = append(o.sources, entry)
		}
	}
	o.minute = o.startMinute(now, true)
	go o.writeReports()
	lock = nil
	return o, nil
}

func physicalObservationPath(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if errors.Is(err, os.ErrNotExist) {
		// A dangling symlink is not a missing directory that can be
		// treated as a lexical path.
		if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
			return "", err
		}
		parent, err := physicalObservationPath(filepath.Dir(path))
		if err != nil {
			return "", err
		}
		return filepath.Join(parent, filepath.Base(path)), nil
	}
	return resolved, err
}

func (o *sensorObservation) startMinute(at time.Time, partial bool) sensorObservationMinute {
	report := sensorObservationMinute{Format: observationFormat, Activation: ActivationObserving, Scope: o.scope,
		Minute: at.Unix() / 60 * 60, TimeBasis: observationTimeBasis,
		Sessions: 1, Partial: partial, PriorDroppedReports: o.dropped,
		Sources: make([]sensorObservationSource, len(o.sources))}
	for i, source := range o.sources {
		source.Counts = slices.Clone(source.Counts)
		source.Coverage = o.states[source.Plane].at(at)
		source.Indeterminate = source.Coverage != coverageObserved
		report.Sources[i] = source
	}
	return report
}

func (o *sensorObservation) advance(at time.Time) time.Time {
	wall := at.Round(0).Sub(o.last.Round(0))
	if wall < 0 {
		o.minute.Partial = true
		return o.last
	}
	gap := wall > 2*time.Second || at.Sub(o.last) > 2*time.Second
	o.last = at
	minute := at.Unix() / 60 * 60
	if minute == o.minute.Minute {
		o.minute.Partial = o.minute.Partial || gap
		return at
	}
	previous := o.minute
	previous.Partial = previous.Partial || gap
	// A source can become stale after the last tick in the minute.
	lastInstant := time.Unix(previous.Minute+60, 0).Add(-time.Nanosecond)
	for i := range previous.Sources {
		source := &previous.Sources[i]
		source.Coverage = o.states[source.Plane].at(lastInstant)
		source.Indeterminate = source.Indeterminate || source.Coverage != coverageObserved
	}
	select {
	case o.pending <- previous:
	default:
		o.dropped++
	}
	o.minute = o.startMinute(at, gap && at.Sub(time.Unix(minute, 0)) > 0)
	o.minute.PriorMissingMinutes = uint64((minute-previous.Minute)/60 - 1)
	return at
}

func (o *sensorObservation) heartbeat(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			o.mu.Lock()
			if o.closed {
				o.mu.Unlock()
				return
			}
			at := o.advance(o.clock())
			for i := range o.minute.Sources {
				source := &o.minute.Sources[i]
				source.Coverage = o.states[source.Plane].at(at)
				source.Indeterminate = source.Indeterminate || source.Coverage != coverageObserved
			}
			o.mu.Unlock()
		}
	}
}

func (o *sensorObservation) coverage(plane, coverage string, freshness time.Duration) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return
	}
	now := o.advance(o.clock())
	old := o.states[plane].at(now)
	state := observationSourceState{coverage: coverage}
	if freshness > 0 {
		state.until = now.Add(freshness)
	}
	o.states[plane] = state
	if coverage == coverageObserved && !o.ready[plane] {
		o.ready[plane] = true
		o.log.Info("sensor observation source ready", "plane", plane)
	}
	for i := range o.minute.Sources {
		source := &o.minute.Sources[i]
		if source.Plane == plane {
			source.Coverage = coverage
			source.Indeterminate = source.Indeterminate || old != coverageObserved || coverage != coverageObserved
		}
	}
}

func (o *sensorObservation) gap(target, plane string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return
	}
	o.advance(o.clock())
	for i := range o.minute.Sources {
		src := &o.minute.Sources[i]
		if src.Plane == plane && (target == "" || src.Target == target) {
			src.Indeterminate = true
		}
	}
}

func (o *sensorObservation) count(recs []*contract.SensorRecord, derivedLogs map[string]uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return
	}
	second := o.advance(o.clock()).UTC().Second()
	for _, r := range recs {
		plane, ok := o.buckets[r.Identity.Target][r.Plane()]
		if !ok {
			continue
		}
		for i := range o.minute.Sources[plane].Counts {
			count := &o.minute.Sources[plane].Counts[i]
			if count.Kind == r.Kind {
				var logBytes uint64
				if r.LogFrag != nil {
					logBytes = uint64(len(r.LogFrag.Content))
				}
				count.add(second, 1, logBytes)
				break
			}
		}
	}
	for target, n := range derivedLogs {
		plane, ok := o.buckets[target][contract.PlaneLog]
		if !ok {
			continue
		}
		for i := range o.minute.Sources[plane].Counts {
			count := &o.minute.Sources[plane].Counts[i]
			if count.Kind == contract.SensorLogRecord {
				count.add(second, n, 0)
				break
			}
		}
	}
}

func (o *sensorObservation) close() error {
	o.closeOnce.Do(func() {
		o.mu.Lock()
		o.advance(o.clock())
		o.closed = true
		o.minute.Partial = true
		final := o.minute
		o.mu.Unlock()
		o.pending <- final
		close(o.pending)
		<-o.finished
		o.closeErr = o.lock.Close()
		if o.dropped != 0 || o.failures.Load() != 0 {
			o.closeErr = errors.Join(o.closeErr, errors.New("sensor observation lost one or more minute reports"))
		}
	})
	return o.closeErr
}

func (o *sensorObservation) writeReports() {
	defer close(o.finished)
	for report := range o.pending {
		report.PriorDroppedReports += o.failures.Load()
		if err := o.writeMinute(report); err != nil {
			o.failures.Add(1)
		}
	}
}

func (o *sensorObservation) writeMinute(report sensorObservationMinute) error {
	slot := report.Minute / 60 % observationSlots
	if slot < 0 {
		slot += observationSlots
	}
	name := fmt.Sprintf("minute-%04d.json", slot)
	var previous sensorObservationMinute
	switch err := readSensorObservation(filepath.Join(o.dir, name), &previous); {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	case (previous.Format != observationLegacyFormat && previous.Format != observationFormat) ||
		previous.Scope != report.Scope || previous.Activation != ActivationObserving || previous.Minute > report.Minute ||
		(previous.Format == observationFormat && previous.TimeBasis != observationTimeBasis):
		return errors.New("sensor observation minute slot has an incompatible scope or clock")
	case previous.Minute == report.Minute:
		if err := report.merge(previous); err != nil {
			return err
		}
	}
	return writeSensorObservation(o.dir, name, report)
}

func (m *sensorObservationMinute) merge(old sensorObservationMinute) error {
	m.Partial = true
	legacy := old.Format == observationLegacyFormat
	m.TimingUnknown = m.TimingUnknown || legacy || old.TimingUnknown
	m.Sessions += old.Sessions
	m.PriorMissingMinutes += old.PriorMissingMinutes
	m.PriorDroppedReports += old.PriorDroppedReports
	if len(m.Sources) != len(old.Sources) {
		return errors.New("incompatible sensor observation sources")
	}
	for i := range m.Sources {
		cur, prev := &m.Sources[i], old.Sources[i]
		if cur.Target != prev.Target || cur.Plane != prev.Plane || cur.Source != prev.Source || len(cur.Counts) != len(prev.Counts) {
			return errors.New("incompatible sensor observation sources")
		}
		cur.Indeterminate = true
		for j := range cur.Counts {
			next, prior := &cur.Counts[j], &prev.Counts[j]
			if next.Kind != prior.Kind {
				return errors.New("incompatible sensor observation kinds")
			}
			next.Events += prior.Events
			next.LogBytes += prior.LogBytes
			// A v1 minute contributes totals without evidence of their
			// timing. Keep those totals outside the UTC second bins.
			if !legacy {
				for second := range next.EventsBySecond {
					next.EventsBySecond[second] += prior.EventsBySecond[second]
					next.LogBytesBySecond[second] += prior.LogBytesBySecond[second]
				}
			}
		}
	}
	return nil
}

func privateObservationFile(path string, flags int) (*os.File, error) {
	fd, err := unix.Open(path, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		f.Close()
		return nil, errors.New("sensor observation report state must be owner-only regular files")
	}
	return f, nil
}

func readSensorObservation(path string, dst any) error {
	f, err := privateObservationFile(path, unix.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size() > maxObservationFile {
		return errors.New("sensor observation report exceeds its bound")
	}
	dec := json.NewDecoder(io.LimitReader(f, maxObservationFile+1))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing json.RawMessage
	if dec.Decode(&trailing) != io.EOF {
		return errors.New("unexpected trailing sensor observation data")
	}
	return nil
}

func writeSensorObservation(dir, name string, value any) error {
	tmp := filepath.Join(dir, "observation.pending")
	f, err := privateObservationFile(tmp, unix.O_CREAT|unix.O_WRONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(0); err != nil {
		return err
	}
	if err := json.NewEncoder(f).Encode(value); err != nil {
		return err
	}
	size, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if size > maxObservationFile {
		return errors.New("sensor observation report exceeds its bound")
	}
	if err := durable.Push([]*os.File{f}); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	return durable.SyncDirs([]string{dir})
}
