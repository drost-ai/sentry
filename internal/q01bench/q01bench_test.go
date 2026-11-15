// Package q01bench is the bounded diagnostic workload of KS-19 Q-01 (the
// lead's writer profiling decision and its measurement corrections of
// 2026-11-01): the frozen envelope's mix of sensor and HTTP evidence
// through the public interfaces into a platform on a real PostgreSQL
// catalog, with its catalog writer measured by operation class
// (internal/catalog/writerdiag), CPU and allocation profiles, PostgreSQL
// statistics and per-item accounting. It is a diagnostic fixture, not a
// qualification: its dataset is small and freshly cached.
//
// Every case has explicit phases. Setup and warmup run first; the
// measurement interval [T0, T1) is bounded by snapshots taken at its two
// instants (counters, the journal head as a watermark, retention cursors);
// input stops at T1 and a bounded drain follows; heavy reads (row counts
// by bucket, profiles written, the journal read back) come last, outside
// the interval. Each item the generator offers carries a marker (a sensor
// record's evidence ID, an HTTP request's Sentry-Request-Id), so the
// accounting counts every offered item as on time, late, missing, failed
// or duplicated rather than measuring only what completed.
package q01bench

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

// Envelope mix (q01d window 2 on aurora, 459,072 sensor records in 10
// minutes): log fragments 71.5%, socket events 9.8%, process exits 9.3%,
// process execs 8.5%, the rest (audit, heartbeats, inventory, gaps, file)
// under 1%; two node producers carried 99%.
const (
	producers       = 2
	batchInterval   = 250 * time.Millisecond
	logContentBytes = 900
	escalateEvery   = 3 * time.Second
)

// HTTP modes. exchange is the E03 reference pair (POST /api/exchange: the
// upstream answers with as many bytes as it received, so 4 KiB in and 4
// KiB out); stream sends the same request body chunked; upload is the
// earlier small-body diagnostic (POST /upload, a short JSON answer), which
// does not exercise the reference byte envelope.
const (
	modeExchange = "exchange"
	modeStream   = "stream"
	modeUpload   = "upload"
)

// load is what the generator offers.
type load struct {
	SensorPerSecond int    `json:"sensor_per_s"`
	HTTPPerSecond   int    `json:"http_per_s"`
	HTTPBytes       int    `json:"http_request_bytes"`
	HTTPMode        string `json:"http_mode"`
}

// phases bounds a case.
type phases struct {
	Warmup  time.Duration `json:"warmup"`
	Measure time.Duration `json:"measure"`
	Drain   time.Duration `json:"drain_max"`
	Profile time.Duration `json:"profile_max"`
	Post    time.Duration `json:"post_read_max"`
}

// config is the workload's configuration, from the environment:
//
//	SENTRY_Q01_SENSOR_RPS  sensor records/s (default 765)
//	SENTRY_Q01_HTTP_RPS    HTTP requests/s (default 100)
//	SENTRY_Q01_HTTP_BYTES  request body bytes (default 4096)
//	SENTRY_Q01_HTTP_MODE   exchange, stream or upload (default exchange)
//	SENTRY_Q01_WARMUP      seconds of load before T0 (default 30)
//	SENTRY_Q01_SECONDS     the measurement interval (default 180)
//	SENTRY_Q01_DRAIN       the drain's bound in seconds (default 60)
//	SENTRY_Q01_POST_READ   the bound in seconds on reading the journal
//	                       back after the drain (default 300)
type config struct {
	// ReferenceProfile (SENTRY_Q01_REFERENCE_PROFILE) runs the supported
	// reference configuration (internal/refprofile) in whatever mode the run
	// is (fresh, aged, fault): its settings, from the same source a
	// deployment of it uses, and nothing that differs from them.
	ReferenceProfile  string `json:"reference_profile,omitempty"`
	FaultProfile      string `json:"fault_profile,omitempty"`
	CustodyRuntime    string `json:"custody_runtime,omitempty"`
	OperatorProfile   string `json:"operator_profile,omitempty"`
	CgroupDiagnostics bool   `json:"cgroup_diagnostics"`
	AgedProfile       string `json:"aged_profile,omitempty"`
	// IncidentProtectionSeconds is the platform's incident protection
	// horizon for this run (SENTRY_Q01_INCIDENT_PROTECTION_SECONDS). Zero
	// leaves incident claims unexpiring, as every earlier run had them.
	IncidentProtectionSeconds int           `json:"incident_protection_seconds,omitempty"`
	RetentionSeconds          int64         `json:"retention_seconds"`
	GroupBucketSeconds        int64         `json:"group_bucket_seconds"`
	GroupSlots                int           `json:"group_slots"`
	DeliveryTrace             bool          `json:"delivery_trace"`
	GroupRetention            bool          `json:"group_retention"`
	SharedPayloads            bool          `json:"shared_payloads"`
	IndexedArchiveWork        bool          `json:"indexed_archive_work"`
	BucketAudit               bool          `json:"bucket_write_audit"`
	ArchiveMode               string        `json:"archive_mode"`
	DatasetGiB                int           `json:"dataset_cap_gib"`
	Metadata                  bool          `json:"metadata_lifecycle"`
	StreamAccounting          bool          `json:"stream_accounting"`
	AccountingPollMS          int           `json:"accounting_poll_ms"`
	Timeline                  time.Duration `json:"maintenance_sample_interval_ns,omitempty"`
	Load                      load
	Phases                    phases
}

func loadConfig() (config, error) {
	c := config{
		RetentionSeconds: 60, GroupBucketSeconds: 10, GroupSlots: 256,
		DatasetGiB: 3, AccountingPollMS: 5000, Load: load{SensorPerSecond: 765, HTTPPerSecond: 100, HTTPBytes: 4096, HTTPMode: modeExchange},
		Phases: phases{Warmup: 30 * time.Second, Measure: 180 * time.Second, Drain: 60 * time.Second, Profile: 60 * time.Second, Post: 300 * time.Second},
	}
	switch os.Getenv("SENTRY_Q01_CUSTODY_RUNTIME") {
	case "":
	case "grouped-v1", "grouped-v2", "grouped-v3", "sealed-v1":
		c.CustodyRuntime = os.Getenv("SENTRY_Q01_CUSTODY_RUNTIME")
	default:
		return c, fmt.Errorf("SENTRY_Q01_CUSTODY_RUNTIME must be empty, grouped-v1, grouped-v2, grouped-v3 or sealed-v1")
	}
	switch os.Getenv("SENTRY_Q01_OPERATOR_PROFILE") {
	case "":
	case "reference-v1":
		c.OperatorProfile = "reference-v1"
	default:
		return c, fmt.Errorf("SENTRY_Q01_OPERATOR_PROFILE must be empty or reference-v1")
	}
	maxDataset, maxWarmup := 16, 600
	switch os.Getenv("SENTRY_Q01_AGED_PROFILE") {
	case "":
	case "one-hour-v1", "one-hour-reserve-v1":
		c.AgedProfile = os.Getenv("SENTRY_Q01_AGED_PROFILE")
		c.RetentionSeconds, c.GroupBucketSeconds, c.GroupSlots = 3600, 300, 512
		c.DatasetGiB = 48
		maxDataset, maxWarmup = 64, 7200
	default:
		return c, fmt.Errorf("SENTRY_Q01_AGED_PROFILE must be empty, one-hour-v1 or one-hour-reserve-v1")
	}
	switch os.Getenv("SENTRY_Q01_DELIVERY_TRACE") {
	case "", "0":
	case "1":
		c.DeliveryTrace = true
	default:
		return c, fmt.Errorf("SENTRY_Q01_DELIVERY_TRACE must be 0 or 1")
	}
	switch os.Getenv("SENTRY_Q01_GROUP_RETENTION") {
	case "", "0":
	case "1":
		c.GroupRetention = true
	default:
		return c, fmt.Errorf("SENTRY_Q01_GROUP_RETENTION must be0or1")
	}
	switch os.Getenv("SENTRY_Q01_SHARED_PAYLOADS") {
	case "", "0":
	case "1":
		c.SharedPayloads = true
	default:
		return c, fmt.Errorf("SENTRY_Q01_SHARED_PAYLOADS must be0or1")
	}
	switch os.Getenv("SENTRY_Q01_BUCKET_AUDIT") {
	case "", "0":
	case "1":
		c.BucketAudit = true
	default:
		return c, fmt.Errorf("SENTRY_Q01_BUCKET_AUDIT must be 0 or 1")
	}
	if c.BucketAudit && os.Getenv("SENTRY_Q01_DIAG") == "0" {
		return c, fmt.Errorf("bucket write audit requires diagnostics")
	}
	switch os.Getenv("SENTRY_Q01_INDEXED_ARCHIVE_WORK") {
	case "", "0":
	case "1":
		c.IndexedArchiveWork = true
	default:
		return c, fmt.Errorf("SENTRY_Q01_INDEXED_ARCHIVE_WORK must be 0 or1")
	}
	c.ArchiveMode = os.Getenv("SENTRY_TEST_ARCHIVE")
	switch c.ArchiveMode {
	case "", "none":
		c.ArchiveMode = "none"
	case "local", "s3":
	default:
		return c, fmt.Errorf("SENTRY_TEST_ARCHIVE must be none, local, or s3 (the test-only fixture)")
	}
	if c.IndexedArchiveWork && c.ArchiveMode == "none" {
		return c, fmt.Errorf("indexed archive work requires an archive")
	}
	if os.Getenv("SENTRY_Q01_REFERENCE_PROFILE") != "" {
		// A reference run keeps an hour of evidence in every mode: its
		// dataset guard has the aged bounds (applyReferenceProfile checks
		// the rest of the configuration).
		maxDataset = 64
		if c.AgedProfile == "" {
			c.DatasetGiB = 48
		}
	}
	ints := []struct {
		name     string
		dst      *int
		min, max int
	}{
		{"SENTRY_Q01_DATASET_GIB", &c.DatasetGiB, 1, maxDataset},
		{"SENTRY_Q01_ACCOUNT_POLL_MS", &c.AccountingPollMS, 100, 5000},
		{"SENTRY_Q01_SENSOR_RPS", &c.Load.SensorPerSecond, 0, 20000},
		{"SENTRY_Q01_HTTP_RPS", &c.Load.HTTPPerSecond, 0, 5000},
		{"SENTRY_Q01_HTTP_BYTES", &c.Load.HTTPBytes, 0, 1 << 20},
		{"SENTRY_Q01_INCIDENT_PROTECTION_SECONDS", &c.IncidentProtectionSeconds, 60, 3650 * 86400},
	}
	for _, x := range ints {
		if v := os.Getenv(x.name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < x.min || n > x.max {
				return c, fmt.Errorf("%s must be an integer from %d to %d", x.name, x.min, x.max)
			}
			*x.dst = n
		}
	}
	durs := []struct {
		name     string
		dst      *time.Duration
		min, max int
	}{
		{"SENTRY_Q01_WARMUP", &c.Phases.Warmup, 0, maxWarmup},
		{"SENTRY_Q01_SECONDS", &c.Phases.Measure, 5, 3600},
		{"SENTRY_Q01_DRAIN", &c.Phases.Drain, 5, 300},
		{"SENTRY_Q01_POST_READ", &c.Phases.Post, 30, 3600},
	}
	for _, x := range durs {
		if v := os.Getenv(x.name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < x.min || n > x.max {
				return c, fmt.Errorf("%s must be seconds from %d to %d", x.name, x.min, x.max)
			}
			*x.dst = time.Duration(n) * time.Second
		}
	}
	if m := os.Getenv("SENTRY_Q01_HTTP_MODE"); m != "" {
		if m != modeExchange && m != modeStream && m != modeUpload {
			return c, fmt.Errorf("SENTRY_Q01_HTTP_MODE must be %s, %s or %s", modeExchange, modeStream, modeUpload)
		}
		c.Load.HTTPMode = m
	}
	switch os.Getenv("SENTRY_Q01_METADATA") {
	case "", "0":
	case "1":
		c.Metadata = true
	default:
		return c, fmt.Errorf("SENTRY_Q01_METADATA must be 0 or 1")
	}
	switch os.Getenv("SENTRY_Q01_STREAM_ACCOUNTING") {
	case "", "0":
	case "1":
		c.StreamAccounting = true
	default:
		return c, fmt.Errorf("SENTRY_Q01_STREAM_ACCOUNTING must be 0 or 1")
	}
	if os.Getenv("SENTRY_Q01_ACCOUNT_POLL_MS") != "" && !c.StreamAccounting {
		return c, fmt.Errorf("explicit accounting poll interval requires streaming accounting")
	}
	if c.Phases.Measure > 300*time.Second && !c.StreamAccounting {
		return c, fmt.Errorf("measurement windows over 300 seconds require streaming accounting")
	}
	needed := c.Phases.Measure + c.Phases.Drain + c.Phases.Post + 30*time.Second
	if c.StreamAccounting {
		needed = accountingReadTimeout + c.Phases.Drain + c.Phases.Post + 30*time.Second
	}
	if c.Metadata && needed > 600*time.Second {
		return c, fmt.Errorf("metadata fixture window/drain/post bounds exceed its accounting horizon")
	}
	if raw := os.Getenv("SENTRY_Q01_TIMELINE_SECONDS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 60 || !c.Metadata {
			return c, fmt.Errorf("SENTRY_Q01_TIMELINE_SECONDS requires metadata and an interval within1–60 seconds")
		}
		c.Timeline = time.Duration(n) * time.Second
	}

	switch os.Getenv("SENTRY_Q01_CGROUP_DIAG") {
	case "", "0":
	case "1":
		if c.Timeline <= 0 {
			return c, fmt.Errorf("cgroup diagnostics requires a maintenance timeline")
		}
		c.CgroupDiagnostics = true
	default:
		return c, fmt.Errorf("SENTRY_Q01_CGROUP_DIAG must be0or1")
	}
	if c.GroupRetention && (!c.Metadata || c.ArchiveMode != "none" && !c.IndexedArchiveWork) {
		return c, fmt.Errorf("grouped fixture requires metadata and indexed archive work when archival is enabled")
	}
	if c.AgedProfile == "one-hour-reserve-v1" && c.DatasetGiB != 48 {
		return c, fmt.Errorf("one-hour-reserve-v1 requires the explicit48GiB reference dataset cap")
	}
	if c.AgedProfile != "" {
		expectedCase := "mixed"
		if c.AgedProfile == "one-hour-reserve-v1" {
			expectedCase = "mature-reserve"
		}
		if c.DatasetGiB <= 8 || !c.GroupRetention || !c.Metadata || !c.StreamAccounting || c.ArchiveMode == "none" || !c.IndexedArchiveWork || os.Getenv("SENTRY_Q01_CASES") != expectedCase || c.Phases.Warmup < 3960*time.Second || c.Phases.Measure < 1800*time.Second || c.Load.SensorPerSecond != 765 || c.Load.HTTPPerSecond != 100 || c.Load.HTTPBytes != 4096 || c.Load.HTTPMode != modeExchange {
			return c, fmt.Errorf("aged profile requires dataset cap >8GiB, full reference load, grouped/archive/metadata/streaming accounting, its exact named case, >=3960s real warmup and >=1800s measurement")
		}
	}
	if err := c.applyReferenceProfile(os.Getenv("SENTRY_Q01_REFERENCE_PROFILE")); err != nil {
		return c, err
	}
	c.Phases.Profile = min(c.Phases.Profile, c.Phases.Measure)
	c.FaultProfile = os.Getenv("SENTRY_Q01_FAULT_PROFILE")
	if c.FaultProfile != "" {
		// The catalog crash runs without the operator workload: calls made
		// while the catalog is down fail by design (catalogCrashProfile).
		operator := "reference-v1"
		if c.FaultProfile == catalogCrashProfile {
			operator = ""
		}
		if c.FaultProfile != "producer-stall-v1" && c.FaultProfile != "finite-overload-v1" && c.FaultProfile != catalogCrashProfile || c.AgedProfile != "" || c.CustodyRuntime != "sealed-v1" || c.OperatorProfile != operator || !c.GroupRetention || !c.Metadata || !c.StreamAccounting || !c.BucketAudit || c.ArchiveMode != "local" || c.Phases.Warmup < 600*time.Second || c.Phases.Measure < 180*time.Second || c.Load.SensorPerSecond != 765 || c.Load.HTTPPerSecond != 100 || c.Load.HTTPBytes != 4096 || c.Load.HTTPMode != modeExchange || envOr("SENTRY_Q01_CASES", "mixed") != "mixed" {
			return c, fmt.Errorf("fault profile requires the explicit fresh full-reference mixed profile")
		}
		if c.FaultProfile == "finite-overload-v1" && (c.Phases.Warmup != 600*time.Second || c.Phases.Measure != 180*time.Second || c.Phases.Drain != 60*time.Second || c.AccountingPollMS != 250) {
			return c, fmt.Errorf("finite-overload-v1 requires600warm/180fault/60drain/250msaccounting")
		}
		// Thirty minutes: the catch-up after the outage is observed whole and
		// the last ten minutes judged as steady operation.
		if c.FaultProfile == catalogCrashProfile && (c.Phases.Measure != 1800*time.Second || c.Phases.Drain != 60*time.Second || c.AccountingPollMS != 250) {
			return c, fmt.Errorf("catalog-crash-v1 requires a 1800 s window, a 60 s drain and 250 ms accounting")
		}
	}
	return c, nil
}
