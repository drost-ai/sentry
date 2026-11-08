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
	b := &bench{cfg: config{AgedProfile: "one-hour-v1"}}
	if _, err := b.prepareOperators(t.TempDir(), operatorAfterWarmup); err == nil {
		t.Fatal("late cohort accepted for one-hour retention")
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
