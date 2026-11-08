package q01bench

import (
	"testing"
	"time"
)

func TestReviewAgedGrantDeclaredBoundAndPhase(t *testing.T) {
	agedTestEnvironment(t)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if n := operatorGrantLifetime(cfg); n != 6420*time.Second || n > 604800*time.Second || int64(n/time.Second) < cfg.RetentionSeconds+cfg.GroupBucketSeconds {
		t.Fatal("default aged grant lifetime bound", n)
	}
	// Even the maxima accepted by individual duration parsers are below the
	// benchmark bound; metadata-horizon validation narrows further.
	cfg.Phases = phases{Warmup: 7200 * time.Second, Measure: 3600 * time.Second, Drain: 300 * time.Second, Post: 3600 * time.Second}
	if n := operatorGrantLifetime(cfg); n != 15000*time.Second || n > 604800*time.Second {
		t.Fatal("maximum grant lifetime bound", n)
	}
	cfg.AgedProfile = ""
	if n := operatorGrantLifetime(cfg); n != 0 {
		t.Fatal("default profile acquired a deadline", n)
	}
	for _, c := range []struct{ aged, phase string }{{"one-hour-v1", operatorAfterWarmup}, {"one-hour-v1", ""}, {"", operatorBeforeAgedWarmup}, {"", ""}} {
		b := bench{cfg: config{AgedProfile: c.aged}}
		// nil Env proves phase validation precedes any API work.
		if _, err := b.prepareOperators(t.TempDir(), c.phase); err == nil {
			t.Fatal("incorrect phase accepted", c)
		}
	}
}

func TestReviewAgedLifetimeCoversDeclaredPhasesAndSetup(t *testing.T) {
	agedTestEnvironment(t)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	phaseTotal := cfg.Phases.Warmup + cfg.Phases.Measure + cfg.Phases.Drain + cfg.Phases.Post
	remaining := operatorGrantLifetime(cfg) - phaseTotal - 30*time.Second
	if remaining < 240*time.Second {
		t.Fatalf("full declared phases plus valid30s setup leave only%s, below the unchanged240s proof guard", remaining)
	}
}

func TestReviewAgedPreparationTimelineHasFiniteAllowance(t *testing.T) {
	start := time.Now()
	timeline := writerTimeline{start: start, width: time.Second, maxIntervals: 7321}
	for _, n := range []int{7200, 7240, 7320} {
		timeline.add(start.Add(time.Duration(n)*time.Second), "group.lookup", "active/", 1, false)
	}
	timeline.add(start.Add(7321*time.Second), "group.lookup", "active/", 1, false)
	if len(timeline.result()) != 3 || timeline.overflow != 1 {
		t.Fatal("aged allowance missing or unbounded", timeline)
	}
	invalid := writerTimeline{start: start, width: time.Second, maxIntervals: 7322}
	invalid.add(start.Add(3601*time.Second), "group.lookup", "active/", 1, false)
	if len(invalid.result()) != 0 || invalid.overflow != 1 {
		t.Fatal("unsupported larger bound accepted", invalid)
	}
	ordinary := writerTimeline{start: start, width: time.Second, maxIntervals: 7201}
	ordinary.add(start.Add(7201*time.Second), "group.lookup", "active/", 1, false)
	if len(ordinary.result()) != 0 || ordinary.overflow != 1 {
		t.Fatal("ordinary bound expanded", ordinary)
	}
}
