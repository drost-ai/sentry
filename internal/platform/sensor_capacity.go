package platform

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
)

// The bbolt catalog is the sensor development profile. E05 measured the
// frozen sensor envelope meeting its latency objectives while the catalog
// fitted in the process's memory and missing them once it outgrew it
// (docs/qualification/e05-kubernetes-sensors.md); sensor evidence grows a
// catalog by tens of gigabytes an hour. The platform therefore refuses
// sensor batches once the catalog's live data passes a limit, by default
// 75% of the memory the process may use, instead of degrading every
// evidence path. The agents keep refused batches in their spools and state
// the outage; HTTP evidence is unaffected. Sensor-scale installations use
// PostgreSQL.

// fallbackSensorCatalogLimit applies when the memory budget is unknown.
const fallbackSensorCatalogLimit = 16 << 30

// defaultSensorCatalogLimit is 75% of the process's memory budget
// (memoryBudget), or 16 GiB when it is unknown, with what it was derived
// from.
func defaultSensorCatalogLimit() (int64, string) {
	if mem, basis := memoryBudget("/"); mem > 0 {
		return mem / 4 * 3, "75% of " + basis
	}
	return fallbackSensorCatalogLimit, "fallback: the memory budget is unknown"
}

// memoryBudget is the memory the process may use: the host's memory
// (/proc/meminfo), or less when a memory limit applies to the process's
// cgroup or one of its ancestors (cgroup v2 memory.max, v1
// memory.limit_in_bytes). In a container the host's memory is not an
// allocatable budget. root is the filesystem root (tests). 0 when neither
// can be read.
func memoryBudget(root string) (int64, string) {
	budget, basis := hostMemory(root), "the host's memory"
	if limit, where := cgroupMemoryLimit(root); limit > 0 && (budget == 0 || limit < budget) {
		budget, basis = limit, "the cgroup memory limit ("+where+")"
	}
	if budget == 0 {
		return 0, ""
	}
	return budget, fmt.Sprintf("%s, %s", basis, gib(budget))
}

func hostMemory(root string) int64 {
	f, err := os.Open(filepath.Join(root, "proc/meminfo"))
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "MemTotal:" {
			kb, err := strconv.ParseInt(fields[1], 10, 64)
			if err == nil {
				return kb << 10
			}
		}
	}
	return 0
}

// cgroupMemoryLimit is the tightest memory limit on the process's cgroup
// path (its cgroup and every ancestor visible in the mount), and the file
// that sets it; 0 when none is set.
func cgroupMemoryLimit(root string) (int64, string) {
	raw, err := os.ReadFile(filepath.Join(root, "proc/self/cgroup"))
	if err != nil {
		return 0, ""
	}
	var best int64
	where := ""
	consider := func(file string) {
		data, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			return
		}
		v := strings.TrimSpace(string(data))
		n, err := strconv.ParseInt(v, 10, 64)
		// "max" (v2) and the page-rounded maximum (v1) mean no limit.
		if err != nil || n <= 0 || n >= 1<<62 {
			return
		}
		if best == 0 || n < best {
			best, where = n, "/"+file
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		var dir, file string
		switch {
		case parts[0] == "0" && parts[1] == "":
			dir, file = "sys/fs/cgroup", "memory.max" // v2
		case containsField(parts[1], "memory"):
			dir, file = "sys/fs/cgroup/memory", "memory.limit_in_bytes" // v1
		default:
			continue
		}
		for p := filepath.Clean("/" + parts[2]); ; p = filepath.Dir(p) {
			consider(filepath.Join(dir, p, file))
			if p == "/" {
				break
			}
		}
	}
	return best, where
}

func containsField(list, v string) bool {
	for _, f := range strings.Split(list, ",") {
		if f == v {
			return true
		}
	}
	return false
}

// admitSensorBatch refuses sensor batches while the bbolt catalog's live
// data exceeds its development limit.
func (p *Platform) admitSensorBatch() error {
	size, ok, err := p.Store.CatalogSize(context.Background())
	if err != nil || !ok || size.InUse <= p.SensorCatalogLimit {
		return nil
	}
	return contract.Errorf(contract.ErrUnavailable, "sensor evidence refused: the bbolt catalog holds %s of live data, beyond its development limit of %s; "+
		"sensor-scale installations use the PostgreSQL catalog, or retention must keep this one below the limit (sensor_catalog_limit_bytes)", gib(size.InUse), gib(p.SensorCatalogLimit))
}

func gib(n int64) string { return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30)) }
