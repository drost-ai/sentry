package api_test

import (
	"context"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

// The bbolt catalog is the sensor development profile: past its limit of
// live data the platform refuses sensor batches with a stated reason (the
// agent keeps them and retries) and health reports the catalog degraded.
// (Only the sensor ingest path is admitted this way.)
func TestBboltCatalogLimitRefusesSensorEvidence(t *testing.T) {
	f := newSensorFixture(t)
	if f.env.Platform.Store.Catalog().Kind != "bbolt" {
		t.Skip("the limit applies to the bbolt catalog")
	}
	if f.env.Platform.SensorCatalogLimit <= 0 {
		t.Fatal("no default limit on a bbolt catalog")
	}
	f.commit(f.exec("exec-cap-1", []byte("x")))
	f.env.Platform.SensorCatalogLimit = 1 // any catalog exceeds it
	err := f.sensor.Do(context.Background(), "POST", "/v1/sensor-producer/record-batches",
		contract.SensorBatch{Format: contract.FormatSensorBatch, Records: []contract.SensorRecord{f.exec("exec-cap-2", []byte("y"))}}, nil)
	if apiCode(err) != contract.ErrUnavailable || !strings.Contains(err.Error(), "development limit") {
		t.Fatalf("a sensor batch beyond the limit: %v", err)
	}
	var h contract.Health
	if err := f.env.AdminClient().Do(context.Background(), "GET", "/v1/health", nil, &h); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.Components {
		if c.Component == "catalog" && (c.Status != "degraded" || !strings.Contains(c.Detail, "sensor evidence limit")) {
			t.Fatalf("catalog health %+v", c)
		}
	}
}
