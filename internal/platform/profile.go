package platform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"runtime/pprof"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/drost-ai/sentry/internal/catalog/writerdiag"
)

// ProfileCapture is an opt-in, bounded diagnostic capture of the running
// platform (KS-19 Q-01 P1): for one fixed window it turns the catalog
// writer's diagnostics on (internal/catalog/writerdiag) and writes, into
// an existing owner-only directory,
//
//   - writer-NNN.json every Interval: the writer's phases and counters by
//     operation class over that interval (their nesting named), the
//     store's commits, writer time and backend reads and writes, Go
//     allocation, GC cycles and pauses, and scheduling latency;
//   - cpu.pprof: one CPU profile of CPU length, centred in the window
//     (samples inside the writer carry a writer_class label);
//   - heap.pprof: the allocation profile at the window's end;
//   - manifest.json: the parameters and each file's SHA-256, last.
//
// There is no listener. Files are created owner-only and never
// overwritten; the diagnostics go off at the window's end. Waits are
// phases (a backend round trip, a commit), not CPU: the CPU profile and
// the phase timings answer different questions.
type ProfileCapture struct {
	Dir      string
	Delay    time.Duration
	Window   time.Duration
	Interval time.Duration
	CPU      time.Duration
}

// Bounds of a capture.
const (
	maxProfileWindow   = 30 * time.Minute
	maxProfileCPU      = 2 * time.Minute
	maxProfileDelay    = 2 * time.Hour
	profileInterval    = time.Minute
	defaultProfileCPU  = time.Minute
	defaultProfileSpan = 10 * time.Minute
)

// ProfileCaptureFromEnv reads a capture from the environment:
// SENTRY_PROFILE_DIR (set: capture on), SENTRY_PROFILE_DELAY_SECONDS
// (default 0, at most 7200), SENTRY_PROFILE_SECONDS (the window, default
// 600, at most 1800) and SENTRY_PROFILE_CPU_SECONDS (default 60, at most
// 120 and the window). It returns nil when the capture is off, and an
// error for any value out of bounds or a directory that is not an
// existing, owner-only directory of this user.
func ProfileCaptureFromEnv(getenv func(string) string) (*ProfileCapture, error) {
	dir := getenv("SENTRY_PROFILE_DIR")
	if dir == "" {
		return nil, nil
	}
	c := &ProfileCapture{Dir: dir, Window: defaultProfileSpan, Interval: profileInterval, CPU: defaultProfileCPU}
	for _, v := range []struct {
		name string
		dst  *time.Duration
		max  time.Duration
	}{
		{"SENTRY_PROFILE_DELAY_SECONDS", &c.Delay, maxProfileDelay},
		{"SENTRY_PROFILE_SECONDS", &c.Window, maxProfileWindow},
		{"SENTRY_PROFILE_CPU_SECONDS", &c.CPU, maxProfileCPU},
	} {
		if s := getenv(v.name); s != "" {
			// Whole seconds are compared before they become a duration,
			// which a large count would overflow.
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil || n < 0 || n > int64(v.max/time.Second) {
				return nil, fmt.Errorf("%s must be whole seconds from 0 to %d", v.name, int64(v.max/time.Second))
			}
			*v.dst = time.Duration(n) * time.Second
		}
	}
	if c.Window < time.Second {
		return nil, errors.New("SENTRY_PROFILE_SECONDS must be at least 1")
	}
	c.CPU = min(c.CPU, c.Window)
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// validate checks a capture's bounds and directory, whether it came from
// the environment or was built directly.
func (c *ProfileCapture) validate() error {
	switch {
	case c.Window <= 0 || c.Window > maxProfileWindow:
		return fmt.Errorf("profile capture: the window must be more than 0 and at most %s", maxProfileWindow)
	case c.Delay < 0 || c.Delay > maxProfileDelay:
		return fmt.Errorf("profile capture: the delay must be from 0 to %s", maxProfileDelay)
	case c.CPU < 0 || c.CPU > maxProfileCPU || c.CPU > c.Window:
		return fmt.Errorf("profile capture: the CPU profile must be from 0 to %s and within the window", maxProfileCPU)
	case c.Interval <= 0 || c.Interval > c.Window:
		return errors.New("profile capture: the interval must be more than 0 and within the window")
	}
	return ownerOnlyDir(c.Dir)
}

func ownerOnlyDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("SENTRY_PROFILE_DIR: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("SENTRY_PROFILE_DIR %s is not a directory", dir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("SENTRY_PROFILE_DIR %s must be owner-only (mode 0700), not %v", dir, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("SENTRY_PROFILE_DIR %s belongs to another user", dir)
	}
	return nil
}

// RunProfileCapture runs a capture until its window ends or ctx is done.
func (p *Platform) RunProfileCapture(ctx context.Context, c *ProfileCapture) error {
	if err := c.validate(); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return nil
	case <-time.After(c.Delay):
	}
	// files is shared with the CPU profile's goroutine.
	files := map[string]string{}
	var filesMu sync.Mutex
	create := func(name string) (*os.File, error) {
		f, err := os.OpenFile(filepath.Join(c.Dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			filesMu.Lock()
			files[name] = ""
			filesMu.Unlock()
		}
		return f, err
	}
	// Every return, early ones included, stops the CPU profile's goroutine.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	writerdiag.Reset()
	writerdiag.Enable(true)
	defer writerdiag.Enable(false)
	start := time.Now()
	end := start.Add(c.Window)
	p.Log.Info("profile capture started", "dir", c.Dir, "window", c.Window, "cpu", c.CPU)

	// The CPU profile lies inside the window (validated), and the window's
	// end cancels and joins it whatever happened, so the capture ends with
	// its window.
	cpuStart := start.Add((c.Window - c.CPU) / 2)
	cpuCtx, cpuCancel := context.WithCancel(ctx)
	defer cpuCancel()
	cpuDone := make(chan error, 1)
	go func() {
		if c.CPU == 0 {
			cpuDone <- nil
			return
		}
		select {
		case <-cpuCtx.Done():
			cpuDone <- nil
			return
		case <-time.After(time.Until(cpuStart)):
		}
		f, err := create("cpu.pprof")
		if err != nil {
			cpuDone <- err
			return
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			f.Close()
			cpuDone <- err
			return
		}
		select {
		case <-cpuCtx.Done():
		case <-time.After(c.CPU):
		}
		pprof.StopCPUProfile()
		cpuDone <- f.Close()
	}()

	n, from := 0, start
	snap := p.profileCounters()
	tick := time.NewTicker(c.Interval)
	defer tick.Stop()
	stopped := false
	for !stopped {
		select {
		case <-ctx.Done():
			stopped = true
		case <-tick.C:
		case <-time.After(time.Until(end)):
			stopped = true
		}
		now := time.Now()
		next := p.profileCounters()
		w := writerdiag.Take()
		writerdiag.Reset()
		n++
		f, err := create(fmt.Sprintf("writer-%03d.json", n))
		if err != nil {
			return err
		}
		err = json.NewEncoder(f).Encode(map[string]any{"from": from, "to": now, "writer": w, "phase_nesting": writerdiag.PhaseNesting, "process": diffCounters(snap, next, now.Sub(from))})
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		from, snap = now, next
	}
	cpuCancel()
	if err := <-cpuDone; err != nil {
		return err
	}
	f, err := create("heap.pprof")
	if err != nil {
		return err
	}
	err = pprof.Lookup("allocs").WriteTo(f, 0)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	for name := range files {
		sum, err := fileSHA256(filepath.Join(c.Dir, name))
		if err != nil {
			return err
		}
		files[name] = sum
	}
	// The manifest, last, lists every other file (not itself).
	m, err := os.OpenFile(filepath.Join(c.Dir, "manifest.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(m).Encode(map[string]any{"format": "drost.sentry.profile-capture.v1", "started_at": start, "ended_at": time.Now(), "delay": c.Delay.String(),
		"window": c.Window.String(), "interval": c.Interval.String(), "cpu": c.CPU.String(), "sha256": files})
	if cerr := m.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	p.Log.Info("profile capture finished", "dir", c.Dir, "files", len(files))
	return nil
}

// profileCounters is the process's state at one instant.
type profileCounters struct {
	commits, reads, writes uint64
	writer                 time.Duration
	mem                    runtime.MemStats
	hists                  map[string]*metrics.Float64Histogram
}

func (p *Platform) profileCounters() profileCounters {
	st := p.Store
	c := profileCounters{commits: st.Commits(), reads: st.BackendReads(), writes: st.BackendWrites(), writer: st.WriterTime(), hists: map[string]*metrics.Float64Histogram{}}
	runtime.ReadMemStats(&c.mem)
	m := []metrics.Sample{{Name: "/sched/latencies:seconds"}, {Name: "/sched/pauses/total/gc:seconds"}}
	metrics.Read(m)
	for _, x := range m {
		if x.Value.Kind() == metrics.KindFloat64Histogram {
			c.hists[x.Name] = x.Value.Float64Histogram()
		}
	}
	return c
}

func diffCounters(a, b profileCounters, d time.Duration) map[string]any {
	s := d.Seconds()
	out := map[string]any{
		"seconds": s, "commits": b.commits - a.commits, "backend_reads": b.reads - a.reads, "backend_writes": b.writes - a.writes,
		"writer_busy_share": (b.writer - a.writer).Seconds() / s,
		"alloc_bytes_per_s": float64(b.mem.TotalAlloc-a.mem.TotalAlloc) / s, "gc_cycles": b.mem.NumGC - a.mem.NumGC,
		"gc_pause_ms": float64(b.mem.PauseTotalNs-a.mem.PauseTotalNs) / 1e6, "heap_inuse_bytes": b.mem.HeapInuse,
		"gomaxprocs": runtime.GOMAXPROCS(0),
	}
	for name, h := range b.hists {
		prev := a.hists[name]
		var total uint64
		counts := make([]uint64, len(h.Counts))
		for i, c := range h.Counts {
			if prev != nil && i < len(prev.Counts) {
				c -= prev.Counts[i]
			}
			counts[i], total = c, total+c
		}
		q := func(f float64) float64 {
			var n uint64
			for i, c := range counts {
				n += c
				if total > 0 && float64(n) >= f*float64(total) {
					up := h.Buckets[i+1]
					if math.IsInf(up, 1) {
						up = h.Buckets[i]
					}
					return up * 1000
				}
			}
			return 0
		}
		out[name] = map[string]any{"count": total, "p50_ms": q(0.5), "p99_ms": q(0.99)}
	}
	return out
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
