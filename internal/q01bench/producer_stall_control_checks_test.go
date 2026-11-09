package q01bench

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func stallStats() genStats {
	return genStats{Seq: []uint64{100, 100}, Terminal: []uint64{100, 100}, Settled: []uint64{100, 100}, PendingRecords: []int64{0, 0}, OutboxBytes: []int64{500, 500}, DeliveryPaused: []bool{false, false}}
}
func TestProducerStallRequiresIndependentProgressAndSettledRecovery(t *testing.T) {
	start := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	f := &producerStallControl{Path: filepath.Join(t.TempDir(), "pause")}
	s := stallStats()
	step := func(n int) {
		t.Helper()
		now := start.Add(time.Duration(n) * time.Second)
		s.PauseObservedAt = &now
		if err := f.advance(now, start, s); err != nil {
			t.Fatal(err)
		}
	}
	step(30)
	s.DeliveryPaused[0] = true
	step(31)
	s.Seq[0] = 12000
	s.Seq[1] = 12000
	s.Terminal[1] = 12000
	s.Settled[1] = 12000
	s.PendingRecords[0] = 11900
	s.OutboxBytes[0] = 40 << 20
	step(60)
	if f.Complete {
		t.Fatal("pause was not held for30s")
	}
	step(61)
	if _, err := os.Stat(f.Path); !os.IsNotExist(err) {
		t.Fatal("pause not released", err)
	}
	s.DeliveryResumeThrough = []uint64{12000, 0}
	s.DeliveryResumedUnixNS = []int64{start.Add(61 * time.Second).UnixNano(), 0}
	s.DeliveryPaused[0] = false
	s.Terminal[0] = 12000
	s.Settled[0] = 11999
	step(62)
	if f.Complete {
		t.Fatal("unsettled floor counted as recovery")
	}
	s.Settled[0] = 12000
	step(63)
	if !f.Complete || len(f.Events) != 4 {
		t.Fatal("recovery not proved", f)
	}
	if f.Events[1].Stats.Terminal[1] != 100 {
		t.Fatal("baseline evidence mutated through stats alias")
	}
}
func TestProducerStallRefusesFalsePauseAndBudgetViolation(t *testing.T) {
	start := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	for _, kind := range []string{"terminal-advanced", "budget-exceeded", "healthy-paused"} {
		t.Run(kind, func(t *testing.T) {
			f := &producerStallControl{Path: filepath.Join(t.TempDir(), "pause")}
			defer f.cleanup()
			s := stallStats()
			now30 := start.Add(30 * time.Second)
			s.PauseObservedAt = &now30
			if err := f.advance(now30, start, s); err != nil {
				t.Fatal(err)
			}
			s.DeliveryPaused[0] = true
			now31 := start.Add(31 * time.Second)
			s.PauseObservedAt = &now31
			if err := f.advance(now31, start, s); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "terminal-advanced":
				s.Terminal[0]++
			case "budget-exceeded":
				s.OutboxBytes[0] = generatorOutboxBytes + 1
			case "healthy-paused":
				s.DeliveryPaused[1] = true
			}
			now40 := start.Add(40 * time.Second)
			s.PauseObservedAt = &now40
			if err := f.advance(now40, start, s); err == nil {
				t.Fatal("false source-stall proof accepted", kind)
			}
		})
	}
}

func TestProducerStallProfileIsExplicitAndKeepsReferenceInputs(t *testing.T) {
	values := map[string]string{"SENTRY_Q01_FAULT_PROFILE": "producer-stall-v1", "SENTRY_Q01_AGED_PROFILE": "", "SENTRY_Q01_CUSTODY_RUNTIME": "sealed-v1", "SENTRY_Q01_OPERATOR_PROFILE": "reference-v1", "SENTRY_Q01_GROUP_RETENTION": "1", "SENTRY_Q01_METADATA": "1", "SENTRY_Q01_STREAM_ACCOUNTING": "1", "SENTRY_Q01_BUCKET_AUDIT": "1", "SENTRY_TEST_ARCHIVE": "local", "SENTRY_Q01_INDEXED_ARCHIVE_WORK": "1", "SENTRY_Q01_CASES": "mixed", "SENTRY_Q01_WARMUP": "600", "SENTRY_Q01_SECONDS": "180", "SENTRY_Q01_SENSOR_RPS": "765", "SENTRY_Q01_HTTP_RPS": "100", "SENTRY_Q01_HTTP_BYTES": "4096", "SENTRY_Q01_HTTP_MODE": "exchange"}
	for k, v := range values {
		t.Setenv(k, v)
	}
	c, err := loadConfig()
	if err != nil || c.FaultProfile != "producer-stall-v1" {
		t.Fatal(c, err)
	}
	for _, bad := range []struct{ k, v string }{{"SENTRY_Q01_FAULT_PROFILE", "unknown"}, {"SENTRY_Q01_SENSOR_RPS", "760"}, {"SENTRY_Q01_HTTP_BYTES", "1024"}, {"SENTRY_Q01_OPERATOR_PROFILE", ""}, {"SENTRY_Q01_SECONDS", "60"}} {
		t.Run(bad.k, func(t *testing.T) {
			t.Setenv(bad.k, bad.v)
			if _, err := loadConfig(); err == nil {
				t.Fatal("weakened fault profile accepted")
			}
		})
	}
}

func TestProducerStallLateSuccessCannotBypassDeadlines(t *testing.T) {
	start := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	s := stallStats()
	now := start.Add(36 * time.Second)
	s.PauseObservedAt = &now
	s.DeliveryPaused[0] = true
	f := &producerStallControl{Phase: "requested", requested: start.Add(30 * time.Second)}
	if err := f.advance(now, start, s); err == nil {
		t.Fatal("late pause success bypassed5s deadline")
	}
	now = start.Add(100 * time.Second)
	s.PauseObservedAt = &now
	s.DeliveryPaused[0] = false
	s.Terminal[0] = 200
	s.Settled[0] = 200
	s.DeliveryResumeThrough = []uint64{200, 0}
	s.DeliveryResumedUnixNS = []int64{start.Add(39 * time.Second).UnixNano(), 0}
	f = &producerStallControl{Phase: "resuming", resumed: start.Add(38 * time.Second), resumeThrough: 100}
	if err := f.advance(now, start, s); err == nil || f.Complete {
		t.Fatal("late settled success bypassed60s recovery deadline", err)
	}
}

func TestProducerStallLateNonzeroResumeBoundaryCannotBypassAckDeadline(t *testing.T) {
	start := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	s := stallStats()
	now := start.Add(50 * time.Second)
	s.PauseObservedAt = &now
	s.Terminal[0] = 200
	s.Settled[0] = 200
	s.DeliveryResumeThrough = []uint64{200, 0}
	s.DeliveryResumedUnixNS = []int64{start.Add(49 * time.Second).UnixNano(), 0}
	f := &producerStallControl{Phase: "resuming", resumed: start.Add(39 * time.Second), resumeThrough: 100}
	if err := f.advance(now, start, s); err == nil || f.Complete {
		t.Fatal("late nonzero resume boundary accepted", err)
	}
}
