package q01bench

import (
	"context"
	"github.com/drost-ai/sentry/internal/contract"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAgedOperatorRefusesPreparationAfterWarmup(t *testing.T) {
	for _, cfg := range []config{{AgedProfile: "one-hour-v1"}, {ReferenceProfile: "capacity-4c8g-r1", RetentionSeconds: 3600}} {
		b := &bench{cfg: cfg}
		if _, err := b.prepareOperators(t.TempDir(), operatorAfterWarmup); err == nil {
			t.Fatalf("late cohort accepted for one-hour retention: %+v", cfg)
		}
	}
}

// A fresh reference run warms up for one retention period before its
// window, so its grant must outlast that, not only the configured warmup.
func TestReferenceOperatorGrantCoversTheRetentionWarmup(t *testing.T) {
	cfg := config{ReferenceProfile: "capacity-4c8g-r1", OperatorProfile: "reference-v1", RetentionSeconds: 3600, GroupBucketSeconds: 300, Phases: phases{Warmup: 600 * time.Second, Measure: 1800 * time.Second, Drain: 60 * time.Second, Post: 300 * time.Second}}
	if got, want := operatorGrantLifetime(cfg), (3960+1800+60+300+300)*time.Second; got != want {
		t.Fatalf("grant lifetime %s, want %s", got, want)
	}
	// A fault window is three minutes: the cohort must still have crossed
	// its retention and one bucket by the window's end (by its start, in
	// fact), and the grant must outlast the warmup actually run.
	fault := cfg
	fault.FaultProfile, fault.Phases.Measure = "producer-stall-v1", 180*time.Second
	if w := mixedWarmup(fault); w < (3600+300)*time.Second {
		t.Fatalf("fault warmup %s leaves the cohort short of its retention and bucket", w)
	}
	if got, want := operatorGrantLifetime(fault), (3960+180+60+300+300)*time.Second; got != want {
		t.Fatalf("fault grant lifetime %s, want %s", got, want)
	}
	if w := mixedWarmup(config{RetentionSeconds: 60, GroupBucketSeconds: 10, Phases: phases{Warmup: 30 * time.Second}}); w != time.Minute {
		t.Fatalf("fixture warmup changed: %s", w)
	}
	if operatorGrantLifetime(config{RetentionSeconds: 60}) != 0 {
		t.Fatal("fresh 60 s fixture got an early-cohort grant")
	}
	aged := config{AgedProfile: "one-hour-v1", RetentionSeconds: 3600, Phases: phases{Warmup: 3960 * time.Second, Measure: 1800 * time.Second, Drain: 60 * time.Second, Post: 300 * time.Second}}
	if got, want := operatorGrantLifetime(aged), (3960+1800+60+300+300)*time.Second; got != want {
		t.Fatalf("aged grant lifetime changed: %s, want %s", got, want)
	}
}

// This is a short public setup test, not an aged-capacity or expiry proof.
// It verifies real selected bytes and the issued bounded grant before the real
// aged warmup. The hour of elapsed custody remains required in qualification.
func TestAgedOperatorCohortPublicPreparationAndAgeGrant(t *testing.T) {
	agedTestEnvironment(t)
	t.Setenv("SENTRY_TEST_CATALOG", "postgresql")
	t.Setenv("SENTRY_POSTGRES_REQUIRED", "1")
	t.Setenv("SENTRY_Q01_OPERATOR_PROFILE", "reference-v1")
	t.Setenv("SENTRY_Q01_CUSTODY_RUNTIME", "grouped-v1")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	// Lower local setup traffic; the host aged profile remains full reference.
	cfg.Load.SensorPerSecond = 60
	cfg.Load.HTTPPerSecond = 50
	dir := t.TempDir()
	b := newBench(t, dir, cfg)
	b.minFree = 1 << 30
	runDir := filepath.Join(dir, "early-setup")
	if err := os.Mkdir(runDir, 0700); err != nil {
		t.Fatal(err)
	}
	b.startLoad(runDir, caseSpec{Name: "early-setup", Load: true})
	defer func() {
		if err := b.stopLoad(15 * time.Second); err != nil {
			t.Error(err)
		}
	}()
	if guard := b.sleepGuardedObserved(10*time.Second, nil); guard != "" {
		t.Fatal(guard)
	}
	op, err := b.prepareOperators(runDir, operatorBeforeAgedWarmup)
	if err != nil {
		t.Fatal(err)
	}
	defer op.close()
	if len(op.held) != 32 || len(op.preserved) != 32 || op.cohortPhase != operatorBeforeAgedWarmup || op.preparedAt.IsZero() {
		t.Fatal("early cohort incomplete")
	}
	for _, set := range [][]protectedEvidence{op.held, op.preserved} {
		for _, r := range set {
			if r.Digest == "" || !r.Sensor && len(r.Bodies) != 2 {
				t.Fatal("unverified early bytes", r.ID)
			}
		}
	}
	// Within each kind every held record was committed before every
	// preserved one: the order the protection assessment relies on.
	for _, kind := range []bool{true, false} {
		var lastHeld, firstPreserved uint64
		firstPreserved = ^uint64(0)
		for _, r := range op.held {
			if r.Sensor == kind {
				if r.JournalSeq == 0 {
					t.Fatal("held record without its journal sequence", r.ID)
				}
				lastHeld = max(lastHeld, r.JournalSeq)
			}
		}
		for _, r := range op.preserved {
			if r.Sensor == kind {
				firstPreserved = min(firstPreserved, r.JournalSeq)
			}
		}
		if lastHeld == 0 || lastHeld >= firstPreserved {
			t.Fatalf("sensor=%t: held records up to %d, preserved from %d", kind, lastHeld, firstPreserved)
		}
	}
	var grants contract.GrantList
	if err := op.client.Do(context.Background(), "GET", "/v1/grants", nil, &grants); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, g := range grants.Grants {
		for _, cap := range g.Capabilities {
			if cap == contract.CapRawRead {
				found = true
				if g.Constraints.MaxEvidenceAgeSeconds != 600 || g.ValidUntil == nil || op.grantUntil == nil || !g.ValidUntil.Equal(*op.grantUntil) || !g.ValidUntil.After(op.preparedAt.Add(time.Duration(cfg.RetentionSeconds+cfg.GroupBucketSeconds)*time.Second)) {
					t.Fatal("enforced grant validity differs from the declared bounded run", g)
				}
			}
		}
	}
	if !found {
		t.Fatal("raw grant absent")
	}
	if op.expiryCrossed || op.result()["complete"] == true {
		t.Fatal("setup fabricated aged expiry")
	}
}
