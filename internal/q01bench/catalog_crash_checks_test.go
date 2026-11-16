package q01bench

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/platform"
)

func TestCatalogCrashRecordsTheFaultAndItsRecovery(t *testing.T) {
	start := time.Date(2026, 11, 15, 4, 0, 0, 0, time.UTC)
	c := newCatalogCrash(start)
	if c.due(start.Add(59*time.Second)) || !c.due(start.Add(time.Minute)) || c.tolerates(start.Add(time.Minute)) {
		t.Fatal("fault schedule")
	}
	if c.verdict() == nil {
		t.Fatal("a run that never killed the catalog passed")
	}
	killed, accepting := start.Add(time.Minute), start.Add(time.Minute+3*time.Second)
	c.killed(killed, accepting, 1000)
	if c.due(killed.Add(time.Second)) || !c.tolerates(killed.Add(119*time.Second)) || c.tolerates(killed.Add(2*time.Minute)) {
		t.Fatal("outage tolerance")
	}
	c.noteError(errors.New("connection refused"))
	c.observed(accepting.Add(-time.Second), 2000) // before the server accepted
	c.observed(accepting.Add(time.Second), 1000)  // the journal had not moved
	if c.Complete || c.verdict() == nil {
		t.Fatal("recovery claimed without new commits after the restart")
	}
	c.observed(accepting.Add(2*time.Second), 1001)
	if !c.Complete || c.verdict() != nil || c.JournalAdvancedTo != 1001 || c.ObserverErrors != 1 {
		t.Fatalf("recovery %+v", c)
	}
	var none *catalogCrash
	if none.due(start) || none.tolerates(start) || none.verdict() != nil {
		t.Fatal("a run without the fault is affected by it")
	}
	none.observed(start, 1)
}

func TestCatalogCrashProfileConfiguration(t *testing.T) {
	referenceTestEnvironment(t)
	for k, v := range map[string]string{"SENTRY_Q01_FAULT_PROFILE": catalogCrashProfile, "SENTRY_Q01_CASES": "mixed", "SENTRY_Q01_WARMUP": "600", "SENTRY_Q01_SECONDS": "1800",
		"SENTRY_Q01_DRAIN": "60", "SENTRY_Q01_ACCOUNT_POLL_MS": "250", "SENTRY_Q01_STREAM_ACCOUNTING": "1", "SENTRY_Q01_BUCKET_AUDIT": "1", "SENTRY_Q01_OPERATOR_PROFILE": ""} {
		t.Setenv(k, v)
	}
	if _, err := loadConfig(); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"SENTRY_Q01_OPERATOR_PROFILE": "reference-v1", "SENTRY_Q01_SECONDS": "300", "SENTRY_Q01_DRAIN": "30", "SENTRY_Q01_BUCKET_AUDIT": "0"} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if _, err := loadConfig(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// A short, light run of the real fault on the PostgreSQL catalog: every
// PostgreSQL process is killed one minute into the window, the server is
// restarted on the same data, and the platform, which keeps running, must
// commit every offered record exactly once.
func TestCatalogCrashUnderLoadLosesNothing(t *testing.T) {
	if os.Getenv("SENTRY_TEST_CATALOG") != "postgresql" {
		t.Skip("the catalog crash needs the PostgreSQL catalog (SENTRY_TEST_CATALOG=postgresql)")
	}
	for _, k := range []string{"SENTRY_Q01_FAULT_PROFILE", "SENTRY_Q01_REFERENCE_PROFILE", "SENTRY_Q01_AGED_PROFILE", "SENTRY_Q01_OPERATOR_PROFILE"} {
		t.Setenv(k, "")
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	// Light load and short periods: the fault and the recovery are real,
	// the qualification's load and timing are not.
	cfg.FaultProfile, cfg.CustodyRuntime = catalogCrashProfile, platform.SealedCustodyV1
	cfg.GroupRetention, cfg.Metadata, cfg.StreamAccounting, cfg.AccountingPollMS = true, true, true, 250
	cfg.ArchiveMode, cfg.IndexedArchiveWork, cfg.RetentionSeconds, cfg.GroupBucketSeconds = "local", true, 60, 10
	cfg.Load = load{SensorPerSecond: 40, HTTPPerSecond: 10, HTTPBytes: 1024, HTTPMode: modeExchange}
	cfg.Phases = phases{Warmup: 5 * time.Second, Measure: 100 * time.Second, Drain: 30 * time.Second, Profile: 0, Post: 60 * time.Second}
	t.Setenv("SENTRY_TEST_ARCHIVE", "local")
	out := t.TempDir()
	b := newBench(t, out, cfg)
	b.minFree = 1 << 30
	b.applyRetention()
	b.run(caseSpec{Name: "mixed", Load: true, Expiring: true, Warmup: max(cfg.Phases.Warmup, time.Minute)})
	data, err := os.ReadFile(filepath.Join(out, "mixed", "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Crash      catalogCrash `json:"catalog_crash"`
		Accounting struct {
			Records struct {
				Missing, Failed int
			} `json:"records"`
			Duplicates int `json:"duplicate_record_events_in_journal"`
		} `json:"accounting"`
	}
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	if !s.Crash.Complete || s.Crash.KilledAt == nil || s.Crash.AcceptingAt == nil || s.Crash.JournalAdvancedAt == nil {
		t.Fatalf("recovery not observed: %+v", s.Crash)
	}
	if s.Accounting.Records.Missing != 0 || s.Accounting.Records.Failed != 0 || s.Accounting.Duplicates != 0 {
		t.Fatalf("records lost or duplicated across the crash: %+v", s.Accounting)
	}
	t.Logf("catalog down %s; new commits seen %s after it accepted again; %d observer errors tolerated",
		s.Crash.AcceptingAt.Sub(*s.Crash.KilledAt), s.Crash.JournalAdvancedAt.Sub(*s.Crash.AcceptingAt), s.Crash.ObserverErrors)
}

// Only the catalog crash lets offers lag behind their schedule, and only up
// to the outage tolerance; the generator's default stays one second.
func TestOnlyTheCatalogCrashRelaxesOfferPacing(t *testing.T) {
	if got := crashOfferLag(config{FaultProfile: catalogCrashProfile}); got != catalogCrashTolerance {
		t.Fatalf("catalog crash offer lag %s", got)
	}
	for _, fault := range []string{"", "producer-stall-v1", "finite-overload-v1"} {
		if got := crashOfferLag(config{FaultProfile: fault}); got != 0 {
			t.Fatalf("%q relaxed offer pacing to %s", fault, got)
		}
	}
	if offerLagAllowance != maxOfferScheduleLag {
		t.Fatalf("offer pacing left at %s by an earlier test", offerLagAllowance)
	}
}

// The harness's schedule proof in a crash run uses the assessor's rule:
// lateness only for offers due during the outage, each made within 30 s of
// the first new commit; one second everywhere else.
func TestCatalogCrashScheduleProofAllowsLatenessOnlyDuringTheOutage(t *testing.T) {
	killed := time.Date(2026, 11, 16, 12, 39, 0, 0, time.UTC)
	advanced := killed.Add(76 * time.Second)
	c := &catalogCrash{KilledAt: &killed, JournalAdvancedAt: &advanced}
	ns := func(t time.Time) int64 { return t.UnixNano() }
	due := killed.Add(10 * time.Second)
	if c.lateOffer(ns(due), ns(advanced.Add(30*time.Second))) || !c.lateOffer(ns(due), ns(advanced.Add(30*time.Second+1))) {
		t.Fatal("outage offers: made by the first new commit + 30 s")
	}
	before, after := killed.Add(-time.Second), advanced.Add(time.Second)
	for _, d := range []time.Time{before, after} {
		if c.lateOffer(ns(d), ns(d.Add(time.Second))) || !c.lateOffer(ns(d), ns(d.Add(time.Second+1))) {
			t.Fatalf("offer due at %s outside the outage: one second", d)
		}
	}
	var none *catalogCrash
	if none.lateOffer(ns(due), ns(due.Add(time.Second))) || !none.lateOffer(ns(due), ns(due.Add(2*time.Second))) {
		t.Fatal("a run without the crash: one second")
	}
	// The proof itself applies the rule.
	w := window{Start: t0.Add(time.Second), End: t0.Add(4 * time.Second)}
	l := load{SensorPerSecond: 765, HTTPPerSecond: 100}
	rows := perfectSchedule()
	for i := range rows {
		if rows[i].K == "h" && rows[i].Due > ns(t0.Add(2*time.Second)) {
			rows[i].T = rows[i].Due + int64(3*time.Second)
			late := time.Unix(0, rows[i].Due)
			k, a := late.Add(-time.Second), late.Add(time.Second)
			if _, err := checkOfferedSchedule(rows, l, w, (&catalogCrash{KilledAt: &k, JournalAdvancedAt: &a}).lateOffer); err != nil {
				t.Fatalf("an offer due in the outage, made within the catch-up: %v", err)
			}
			k, a = late.Add(time.Second), late.Add(2*time.Second)
			if _, err := checkOfferedSchedule(rows, l, w, (&catalogCrash{KilledAt: &k, JournalAdvancedAt: &a}).lateOffer); err == nil {
				t.Fatal("an offer due before the outage was allowed to be late")
			}
			break
		}
	}
}

func TestReferenceCrashRunsWriteTheScheduleProof(t *testing.T) {
	for _, c := range []struct {
		cfg  config
		want bool
	}{
		{config{OperatorProfile: "reference-v1"}, true},
		{config{FaultProfile: catalogCrashProfile, ReferenceProfile: "capacity-4c8g-r1"}, true},
		{config{FaultProfile: catalogCrashProfile}, false}, // the light PostgreSQL smoke run
		{config{}, false},
	} {
		if got := writesScheduleProof(c.cfg); got != c.want {
			t.Fatalf("%+v: %v", c.cfg, got)
		}
	}
}
