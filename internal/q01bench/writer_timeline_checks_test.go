package q01bench

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestWriterTimelineSeparatesIntervalsAndUnclassifiedSamples(t *testing.T) {
	start := time.Now().UTC()
	timeline := writerTimeline{start: start, width: 10 * time.Second}
	timeline.add(start, "group.lookup", "active/", 1, false)
	timeline.add(start.Add(time.Second), "legacy.lookup", "idle in transaction/Client:ClientRead", 1, false)
	timeline.add(start.Add(2*time.Second), "", "", 0, false)
	timeline.add(start.Add(3*time.Second), "", "", 2, false)
	timeline.add(start.Add(4*time.Second), "", "", 0, true)
	timeline.add(start.Add(10*time.Second), "group.scoped_lookup", "active/", 1, false)
	got := timeline.result()
	if len(got) != 2 || got[0].Samples != 5 || got[0].Classes["group.lookup"] != 1 || got[0].Missing != 1 || got[0].Multiple != 1 || got[0].Errors != 1 || got[1].Samples != 1 {
		t.Fatalf("timeline %+v", got)
	}
	if !got[0].End.Equal(got[1].Start) {
		t.Fatal("interval boundaries disagree")
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "SELECT") || strings.Contains(string(encoded), "SECRET") {
		t.Fatal("timeline leaked SQL/evidence")
	}
}

func TestWriterTimelineBoundsAndDisabledMode(t *testing.T) {
	start := time.Now().UTC()
	timeline := writerTimeline{start: start, width: time.Second}
	timeline.add(start.Add(-time.Nanosecond), "other", "active/", 1, false)
	timeline.add(start.Add(3601*time.Second), "other", "active/", 1, false)
	if timeline.overflow != 2 || len(timeline.result()) != 0 {
		t.Fatal("out-of-window samples silently accepted")
	}
	timeline = writerTimeline{start: start}
	timeline.add(start, "other", "active/", 1, false)
	if len(timeline.result()) != 0 || timeline.overflow != 0 {
		t.Fatal("disabled timeline collected samples")
	}
}

func TestWarmupWriterTimelineCoversTwoHoursWithinItsOwnBound(t *testing.T) {
	start := time.Now().UTC()
	timeline := writerTimeline{start: start, width: time.Second, maxIntervals: 7201}
	timeline.add(start.Add(7200*time.Second), "group.lookup", "active/", 1, false)
	timeline.add(start.Add(7201*time.Second), "group.lookup", "active/", 1, false)
	if timeline.overflow != 1 || len(timeline.result()) != 1 {
		t.Fatal("warmup diagnostics lost the end of the supported two-hour window")
	}
	// Unsupported larger allocations cannot silently expand the bound.
	timeline = writerTimeline{start: start, width: time.Second, maxIntervals: 7202}
	timeline.add(start.Add(3601*time.Second), "other", "active/", 1, false)
	if timeline.overflow != 1 || len(timeline.result()) != 0 {
		t.Fatal("invalid diagnostic bound was accepted")
	}
}
