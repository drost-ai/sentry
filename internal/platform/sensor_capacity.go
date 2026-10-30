package platform

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/drost-ai/sentry/internal/contract"
)

// The bbolt catalog is the sensor development profile. E05 measured the
// frozen sensor envelope meeting its latency objectives while the catalog
// fitted in the host's memory and missing them once it outgrew it
// (docs/qualification/e05-kubernetes-sensors.md); sensor evidence grows a
// catalog by tens of gigabytes an hour. The platform therefore refuses
// sensor batches once the catalog's live data passes a limit, by default
// 75% of the host's memory, instead of degrading every evidence path. The
// agents keep refused batches in their spools and state the outage; HTTP
// evidence is unaffected. Sensor-scale installations use PostgreSQL.

// fallbackSensorCatalogLimit applies when the host's memory is unknown.
const fallbackSensorCatalogLimit = 16 << 30

// defaultSensorCatalogLimit is 75% of the host's memory (Linux
// /proc/meminfo), or 16 GiB when it cannot be read.
func defaultSensorCatalogLimit() int64 {
	if mem := hostMemory(); mem > 0 {
		return mem / 4 * 3
	}
	return fallbackSensorCatalogLimit
}

func hostMemory() int64 {
	f, err := os.Open("/proc/meminfo")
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
