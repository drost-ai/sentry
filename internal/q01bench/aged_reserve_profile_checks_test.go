package q01bench

import (
	"testing"
	"time"
)

func TestAgedReserveProfileKeepsRealAgingAndFullReferenceWindow(t *testing.T) {
	agedTestEnvironment(t)
	t.Setenv("SENTRY_Q01_AGED_PROFILE", "one-hour-reserve-v1")
	t.Setenv("SENTRY_Q01_CASES", "mature-reserve")
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !matureProfileMatches(c) || matureSeedDurationSeconds(c) != 600 || c.Phases.Warmup != 3960*time.Second || c.Phases.Measure < 1800*time.Second {
		t.Fatal("aged reserve profile changed required phases", c)
	}
	ordinary := c
	ordinary.AgedProfile = "one-hour-v1"
	if operatorGrantLifetime(c)-operatorGrantLifetime(ordinary) != 600*time.Second {
		t.Fatal("early raw grant omitted real seed duration")
	}
	if matureSeedDurationSeconds(config{}) != 60 {
		t.Fatal("fresh seed duration changed")
	}
	for _, bad := range []struct{ k, v string }{{"SENTRY_Q01_CASES", "mixed"}, {"SENTRY_Q01_WARMUP", "3959"}, {"SENTRY_Q01_SECONDS", "1799"}, {"SENTRY_Q01_SENSOR_RPS", "764"}, {"SENTRY_Q01_HTTP_RPS", "99"}, {"SENTRY_Q01_DATASET_GIB", "8"}, {"SENTRY_Q01_DATASET_GIB", "47"}, {"SENTRY_Q01_DATASET_GIB", "49"}} {
		t.Run(bad.k, func(t *testing.T) {
			t.Setenv(bad.k, bad.v)
			if _, err := loadConfig(); err == nil {
				t.Fatal("weakened aged reserve accepted", bad)
			}
		})
	}
	t.Setenv("SENTRY_Q01_AGED_PROFILE", "one-hour-v1")
	if _, err := loadConfig(); err == nil {
		t.Fatal("existing aged mixed profile silently acquired reserve semantics")
	}
}

func TestAgedReserveWarmSamplingIncludesSeedAtMaximumAllowedWarmup(t *testing.T) {
	c := config{AgedProfile: "one-hour-reserve-v1", OperatorProfile: "reference-v1"}
	if warmWriterSampleLimit(c) < 7200+600+120+1 {
		t.Fatal("warmup/seed/setup samples truncated", warmWriterSampleLimit(c))
	}
	c.AgedProfile = "one-hour-v1"
	if warmWriterSampleLimit(c) != 7321 {
		t.Fatal("existing aged sampler budget changed")
	}
}

func TestAgedReserveTimelineAcceptsOnlyItsExplicitExtendedBound(t *testing.T) {
	start := time.Now().UTC()
	timeline := writerTimeline{start: start, width: time.Second, maxIntervals: 7921}
	timeline.add(start.Add(7920*time.Second), "group.lookup", "active/", 1, false)
	if timeline.overflow != 0 || len(timeline.intervals) != 1 {
		t.Fatal("named extended timeline was silently truncated", timeline.overflow)
	}
	timeline.add(start.Add(7921*time.Second), "group.lookup", "active/", 1, false)
	if timeline.overflow != 1 {
		t.Fatal("extended profile exceeded its finite bound")
	}
	invalid := writerTimeline{start: start, width: time.Second, maxIntervals: 7922}
	invalid.add(start.Add(3601*time.Second), "group.lookup", "active/", 1, false)
	if invalid.overflow != 1 {
		t.Fatal("arbitrary timeline extension accepted")
	}
}
