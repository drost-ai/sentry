package q01bench

import (
	"errors"
	"testing"
	"time"
)

func TestFiniteRecoveryCannotPassWithLateSuccessfulWitness(t *testing.T) {
	deadline := time.Now()
	now := deadline.Add(-time.Second)
	calls := 0
	witness := func() error { calls++; now = deadline.Add(time.Nanosecond); return nil }
	if err := finiteRecoveryWitness(deadline, witness, func() time.Time { return now }); err == nil || calls != 1 {
		t.Fatal("late witness accepted", err, calls)
	}
	sentinel := errors.New("witness failed")
	if err := finiteRecoveryWitness(deadline, func() error { return sentinel }, func() time.Time { return deadline }); !errors.Is(err, sentinel) {
		t.Fatal("witness failure hidden", err)
	}
	if err := finiteRecoveryWitness(deadline, func() error { return nil }, func() time.Time { return deadline }); err != nil {
		t.Fatal("inclusive deadline changed", err)
	}
}

func TestFiniteOverloadRequiresEverySourceCommittedAndSettled(t *testing.T) {
	valid := func() genStats {
		return genStats{Final: true, Seq: []uint64{100, 200}, Terminal: []uint64{100, 200}, Settled: []uint64{100, 200}, PendingRecords: []int64{0, 0}, Backlog: []int64{0, 0}}
	}
	if err := finiteFinal(valid()); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*genStats){func(s *genStats) { s.Final = false }, func(s *genStats) { s.Failed = 1 }, func(s *genStats) { s.HTTPErrors = 1 }, func(s *genStats) { s.Fatal = "lost" }, func(s *genStats) { s.HistoryBroken = true }, func(s *genStats) { s.Terminal[0]-- }, func(s *genStats) { s.Settled[1]-- }, func(s *genStats) { s.PendingRecords[0] = 1 }, func(s *genStats) { s.Backlog[1] = 1 }, func(s *genStats) { s.Seq = nil }} {
		s := valid()
		change(&s)
		if err := finiteFinal(s); err == nil {
			t.Fatal("incomplete final accepted", s)
		}
	}
}

func TestFiniteOfferCohortEndsAtGeneratorDueBoundary(t *testing.T) {
	start := time.Now()
	c := genConfig{OfferSpanNS: int64(30 * time.Second)}
	for _, step := range []time.Duration{2500 * time.Microsecond, 250 * time.Millisecond} {
		count := 0
		for due := start.Add(step); withinOfferSpan(c, start, due); due = due.Add(step) {
			count++
		}
		if count != int(30*time.Second/step)-1 {
			t.Fatal("due cohort changed", step, count)
		}
	}
	if withinOfferSpan(c, start, start.Add(30*time.Second)) {
		t.Fatal("end boundary admitted")
	}
	if !withinOfferSpan(genConfig{}, start, start.Add(100*time.Hour)) {
		t.Fatal("default generator was bounded")
	}
}

func TestFiniteOverloadProfileIsExplicitAndKeepsOriginalReference(t *testing.T) {
	values := map[string]string{"SENTRY_Q01_FAULT_PROFILE": "finite-overload-v1", "SENTRY_Q01_AGED_PROFILE": "", "SENTRY_Q01_CUSTODY_RUNTIME": "sealed-v1", "SENTRY_Q01_OPERATOR_PROFILE": "reference-v1", "SENTRY_Q01_GROUP_RETENTION": "1", "SENTRY_Q01_METADATA": "1", "SENTRY_Q01_STREAM_ACCOUNTING": "1", "SENTRY_Q01_BUCKET_AUDIT": "1", "SENTRY_TEST_ARCHIVE": "local", "SENTRY_Q01_INDEXED_ARCHIVE_WORK": "1", "SENTRY_Q01_CASES": "mixed", "SENTRY_Q01_WARMUP": "600", "SENTRY_Q01_SECONDS": "180", "SENTRY_Q01_DRAIN": "60", "SENTRY_Q01_ACCOUNT_POLL_MS": "250", "SENTRY_Q01_SENSOR_RPS": "765", "SENTRY_Q01_HTTP_RPS": "100", "SENTRY_Q01_HTTP_BYTES": "4096", "SENTRY_Q01_HTTP_MODE": "exchange"}
	for k, v := range values {
		t.Setenv(k, v)
	}
	if _, err := loadConfig(); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"SENTRY_Q01_WARMUP": "601", "SENTRY_Q01_SECONDS": "181", "SENTRY_Q01_DRAIN": "61", "SENTRY_Q01_ACCOUNT_POLL_MS": "500", "SENTRY_Q01_SENSOR_RPS": "1530", "SENTRY_Q01_OPERATOR_PROFILE": ""} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if _, err := loadConfig(); err == nil {
				t.Fatal("unreviewed finite fault accepted", k, v)
			}
		})
	}
}
