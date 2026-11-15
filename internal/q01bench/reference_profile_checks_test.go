package q01bench

import (
	"encoding/json"
	"testing"

	"github.com/drost-ai/sentry/internal/pgprofile"
	"github.com/drost-ai/sentry/internal/refprofile"
	"github.com/drost-ai/sentry/internal/retention"
)

func referenceTestEnvironment(t *testing.T) {
	t.Helper()
	for _, key := range []string{"SENTRY_Q01_CASES", "SENTRY_Q01_AGED_PROFILE", "SENTRY_Q01_FAULT_PROFILE", "SENTRY_Q01_CGROUP_DIAG", "SENTRY_Q01_DATASET_GIB", "SENTRY_Q01_ACCOUNT_POLL_MS", "SENTRY_Q01_SHARED_PAYLOADS", "SENTRY_Q01_TIMELINE_SECONDS", "SENTRY_Q01_HTTP_MODE", "SENTRY_Q01_HTTP_BYTES", "SENTRY_Q01_HTTP_RPS", "SENTRY_Q01_SENSOR_RPS", "SENTRY_Q01_WARMUP", "SENTRY_Q01_SECONDS"} {
		t.Setenv(key, "")
	}
	for key, value := range map[string]string{"SENTRY_Q01_REFERENCE_PROFILE": refprofile.Name, "SENTRY_Q01_CUSTODY_RUNTIME": "sealed-v1", "SENTRY_Q01_GROUP_RETENTION": "1", "SENTRY_Q01_METADATA": "1",
		"SENTRY_Q01_INDEXED_ARCHIVE_WORK": "1", "SENTRY_TEST_ARCHIVE": "local", "SENTRY_Q01_INCIDENT_PROTECTION_SECONDS": "3600", "SENTRY_PGTEST_RESOURCE_PROFILE": pgprofile.CapacityV2} {
		t.Setenv(key, value)
	}
}

// A reference run, fresh or aged, runs exactly the reference configuration
// a deployment of it uses: the same source builds both.
func TestReferenceRunIsTheReferenceConfiguration(t *testing.T) {
	referenceTestEnvironment(t)
	for _, mode := range []string{"fresh", "aged"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "aged" {
				for k, v := range map[string]string{"SENTRY_Q01_AGED_PROFILE": "one-hour-reserve-v1", "SENTRY_Q01_DATASET_GIB": "48", "SENTRY_Q01_STREAM_ACCOUNTING": "1", "SENTRY_Q01_CASES": "mature-reserve", "SENTRY_Q01_WARMUP": "3960", "SENTRY_Q01_SECONDS": "1800"} {
					t.Setenv(k, v)
				}
			}
			cfg, err := loadConfig()
			if err != nil {
				t.Fatal(err)
			}
			ref := refprofile.Reference()
			if got := *runGroupRetention(cfg, 0); got != ref.GroupRetention {
				t.Fatalf("group retention\n got %+v\nwant %+v", got, ref.GroupRetention)
			}
			got, _ := json.Marshal(retention.MetadataConfig(refprofile.Metadata()))
			want, _ := json.Marshal(ref.Metadata)
			if string(got) != string(want) {
				t.Fatal("metadata differs")
			}
			if cfg.ReferenceProfile != refprofile.Name || int64(cfg.IncidentProtectionSeconds) != ref.IncidentProtectionSeconds {
				t.Fatalf("config %+v", cfg)
			}
			// An hour of evidence is kept in every mode; the guard allows it.
			if cfg.DatasetGiB != 48 {
				t.Fatalf("dataset guard %d GiB", cfg.DatasetGiB)
			}
		})
	}
}

// The aged diagnostic runs made before the reference profile existed (the
// ordinary run on d3bdf91 among them) ran the same group retention.
func TestAgedReserveProfileRanTheReferenceRetention(t *testing.T) {
	agedTestEnvironment(t)
	t.Setenv("SENTRY_Q01_CUSTODY_RUNTIME", "sealed-v1")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got := *runGroupRetention(cfg, 0); got != refprofile.GroupRetention() {
		t.Fatalf("aged retention %+v", got)
	}
}

// The standalone burst runs the reference configuration with the burst as
// its only load; a partial background load is still refused.
func TestReferenceBurstRunsWithoutBackgroundLoad(t *testing.T) {
	referenceTestEnvironment(t)
	t.Setenv("SENTRY_Q01_CASES", "burst")
	t.Setenv("SENTRY_Q01_SENSOR_RPS", "0")
	t.Setenv("SENTRY_Q01_HTTP_RPS", "0")
	if _, err := loadConfig(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SENTRY_Q01_SENSOR_RPS", "")
	if _, err := loadConfig(); err == nil {
		t.Fatal("burst beside a partial background load accepted")
	}
	t.Setenv("SENTRY_Q01_CASES", "mixed")
	t.Setenv("SENTRY_Q01_SENSOR_RPS", "0")
	if _, err := loadConfig(); err == nil {
		t.Fatal("a mixed run without the reference load accepted")
	}
}

func TestReferenceRunRefusesADifferentSetting(t *testing.T) {
	for key, value := range map[string]string{
		"SENTRY_Q01_REFERENCE_PROFILE":           "capacity-4c8g-r0",
		"SENTRY_Q01_CUSTODY_RUNTIME":             "grouped-v3",
		"SENTRY_Q01_INCIDENT_PROTECTION_SECONDS": "",
		"SENTRY_PGTEST_RESOURCE_PROFILE":         pgprofile.CapacityV1,
		"SENTRY_Q01_SHARED_PAYLOADS":             "1",
		"SENTRY_Q01_HTTP_RPS":                    "500",
		"SENTRY_Q01_METADATA":                    "0",
		"SENTRY_TEST_ARCHIVE":                    "none",
	} {
		t.Run(key, func(t *testing.T) {
			referenceTestEnvironment(t)
			t.Setenv(key, value)
			if key == "SENTRY_TEST_ARCHIVE" {
				t.Setenv("SENTRY_Q01_INDEXED_ARCHIVE_WORK", "0")
			}
			// Refused, by the reference check or by an earlier one.
			if _, err := loadConfig(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
