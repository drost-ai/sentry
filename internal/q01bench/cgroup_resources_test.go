package q01bench

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/metrics"
	"strconv"
	"strings"
	"time"
)

// These counters cover the entire fixture cgroup: platform, gateway,
// generator and PostgreSQL. They are not process-only CPU measurements.
type cgroupResources struct {
	StartedAt        time.Time `json:"started_at"`
	EndedAt          time.Time `json:"ended_at"`
	UsageUS          uint64    `json:"cpu_usage_us"`
	UserUS           uint64    `json:"cpu_user_us"`
	SystemUS         uint64    `json:"cpu_system_us"`
	Periods          uint64    `json:"cpu_periods"`
	ThrottledPeriods uint64    `json:"cpu_throttled_periods"`
	ThrottledUS      uint64    `json:"cpu_throttled_us"`
	QuotaUS          int64     `json:"cpu_quota_us"`
	PeriodUS         int64     `json:"cpu_period_us"`
	MemoryBytes      uint64    `json:"memory_current_bytes"`
	MemoryLimit      int64     `json:"memory_limit_bytes"`
	OOMKills         uint64    `json:"oom_kills"`
	// Where the container's memory is: anonymous (process heaps and
	// PostgreSQL's shared buffers) against file cache, cumulative memory
	// pressure, and this process's own live Go heap. The benchmark shares the
	// product's container, so its heap is taken from the limit under test.
	// Absent files leave these zero; they are diagnostics, not gates.
	MemoryAnon       uint64 `json:"memory_anon_bytes,omitempty"`
	MemoryFile       uint64 `json:"memory_file_bytes,omitempty"`
	MemoryShmem      uint64 `json:"memory_shmem_bytes,omitempty"`
	PressureSomeUS   uint64 `json:"memory_pressure_some_us,omitempty"`
	PressureFullUS   uint64 `json:"memory_pressure_full_us,omitempty"`
	GoHeapObjects    uint64 `json:"go_heap_objects_bytes,omitempty"`
	GoRuntimeTotal   uint64 `json:"go_runtime_total_bytes,omitempty"`
	AccountingEvents int    `json:"accounting_completions_retained,omitempty"`
}

// memoryBreakdown fills the optional memory fields.
func (s *cgroupResources) memoryBreakdown(root string) {
	if raw, err := os.ReadFile(filepath.Join(root, "memory.stat")); err == nil && len(raw) <= 1<<16 {
		for _, line := range strings.Split(string(raw), "\n") {
			name, value, ok := strings.Cut(line, " ")
			n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
			if !ok || err != nil {
				continue
			}
			switch name {
			case "anon":
				s.MemoryAnon = n
			case "file":
				s.MemoryFile = n
			case "shmem":
				s.MemoryShmem = n
			}
		}
	}
	if raw, err := os.ReadFile(filepath.Join(root, "memory.pressure")); err == nil && len(raw) <= 4096 {
		for _, line := range strings.Split(string(raw), "\n") {
			i := strings.Index(line, "total=")
			if i < 0 {
				continue
			}
			n, err := strconv.ParseUint(strings.TrimSpace(line[i+len("total="):]), 10, 64)
			if err != nil {
				continue
			}
			if strings.HasPrefix(line, "some") {
				s.PressureSomeUS = n
			} else if strings.HasPrefix(line, "full") {
				s.PressureFullUS = n
			}
		}
	}
	samples := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/memory/classes/total:bytes"}}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindUint64 {
		s.GoHeapObjects = samples[0].Value.Uint64()
	}
	if samples[1].Value.Kind() == metrics.KindUint64 {
		s.GoRuntimeTotal = samples[1].Value.Uint64()
	}
}

func cgroupFile(root, name string) ([]byte, error) {
	f, err := os.Open(filepath.Join(root, name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err == nil && len(raw) > 4096 {
		err = fmt.Errorf("cgroup %s exceeds diagnostic size bound", name)
	}
	return raw, err
}

func cgroupCounters(raw []byte, required ...string) (map[string]uint64, error) {
	values := map[string]uint64{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		parts := strings.Fields(line)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid cgroup counter row")
		}
		if _, exists := values[parts[0]]; exists {
			return nil, fmt.Errorf("duplicate cgroup counter")
		}
		n, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid cgroup counter value")
		}
		values[parts[0]] = n
	}
	for _, key := range required {
		if _, exists := values[key]; !exists {
			return nil, fmt.Errorf("missing required cgroup counter %s", key)
		}
	}
	return values, nil
}

func readCgroupResources(root string) (cgroupResources, error) {
	s := cgroupResources{StartedAt: time.Now().UTC()}
	read := func(name string) (string, error) {
		raw, err := cgroupFile(root, name)
		return strings.TrimSpace(string(raw)), err
	}
	cpu, err := read("cpu.stat")
	if err != nil {
		return s, err
	}
	values, err := cgroupCounters([]byte(cpu), "usage_usec", "user_usec", "system_usec", "nr_periods", "nr_throttled", "throttled_usec")
	if err != nil {
		return s, err
	}
	s.UsageUS, s.UserUS, s.SystemUS = values["usage_usec"], values["user_usec"], values["system_usec"]
	s.Periods, s.ThrottledPeriods, s.ThrottledUS = values["nr_periods"], values["nr_throttled"], values["throttled_usec"]
	maximum, err := read("cpu.max")
	if err != nil {
		return s, err
	}
	parts := strings.Fields(maximum)
	if len(parts) != 2 {
		return s, fmt.Errorf("invalid cgroup cpu.max")
	}
	s.QuotaUS = -1
	if parts[0] != "max" {
		s.QuotaUS, err = strconv.ParseInt(parts[0], 10, 64)
		if err != nil || s.QuotaUS <= 0 {
			return s, fmt.Errorf("invalid cgroup CPU quota")
		}
	}
	s.PeriodUS, err = strconv.ParseInt(parts[1], 10, 64)
	if err != nil || s.PeriodUS <= 0 {
		return s, fmt.Errorf("invalid cgroup CPU period")
	}
	memory, err := read("memory.current")
	if err != nil {
		return s, err
	}
	s.MemoryBytes, err = strconv.ParseUint(memory, 10, 64)
	if err != nil {
		return s, fmt.Errorf("invalid cgroup memory.current")
	}
	maximum, err = read("memory.max")
	if err != nil {
		return s, err
	}
	s.MemoryLimit = -1
	if maximum != "max" {
		s.MemoryLimit, err = strconv.ParseInt(maximum, 10, 64)
		if err != nil || s.MemoryLimit <= 0 {
			return s, fmt.Errorf("invalid cgroup memory limit")
		}
	}
	events, err := read("memory.events")
	if err != nil {
		return s, err
	}
	values, err = cgroupCounters([]byte(events), "oom_kill")
	if err != nil {
		return s, err
	}
	s.memoryBreakdown(root)
	s.OOMKills, s.EndedAt = values["oom_kill"], time.Now().UTC()
	return s, nil
}
