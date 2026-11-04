package writerdiag

import (
	"testing"
	"time"
)

// Off, nothing is recorded; on, durations land in bounded buckets whose
// percentiles bracket the recorded values.
func TestRecordsOnlyWhileEnabled(t *testing.T) {
	Reset()
	Enable(false)
	Record(ClassOther, PhaseHeld, time.Second)
	Count(ClassOther, CountAttempts, 1)
	if s := Take(); len(s.Phases) != 0 || len(s.Counters) != 0 {
		t.Fatalf("recorded while off: %+v", s)
	}
	Enable(true)
	defer Enable(false)
	for i := 1; i <= 100; i++ {
		Record(ClassDetector, PhaseHeld, time.Duration(i)*time.Millisecond)
	}
	Count(ClassDetector, CountAttempts, 3)
	s := Take()
	if len(s.Phases) != 1 || len(s.Counters) != 1 || s.Counters[0].Value != 3 {
		t.Fatalf("snapshot %+v", s)
	}
	p := s.Phases[0]
	if p.N != 100 || p.Max != 100*time.Millisecond || p.Sum != 5050*time.Millisecond {
		t.Fatalf("phase %+v", p)
	}
	// Bucket upper bounds: within one bucket (19%) above the true value.
	for _, c := range []struct {
		got, want time.Duration
	}{{p.P50, 50 * time.Millisecond}, {p.P95, 95 * time.Millisecond}, {p.P99, 99 * time.Millisecond}} {
		if c.got < c.want || float64(c.got) > float64(c.want)*1.2 {
			t.Fatalf("percentile %v for %v (%+v)", c.got, c.want, p)
		}
	}
	Reset()
	if s := Take(); len(s.Phases) != 0 {
		t.Fatal("reset kept phases")
	}
}

// Callers map to fixed classes, whatever their arguments.
func TestClassify(t *testing.T) {
	for chain, want := range map[string]string{
		"ingest.(*SensorService).CommitBatch":                              ClassSensorCommit,
		"ingest.(*Service).stageInline ingest.(*Service).CommitBatch":      ClassHTTPStage,
		"ingest.(*Service).CommitBatch api.(*Server).commitBatch":          ClassHTTPCommit,
		"detect.(*Detector).ProcessAvailable":                              ClassDetector,
		"retention.(*Service).update retention.(*Service).planPhase":       ClassRetentionSelect,
		"retention.(*Service).update retention.(*Service).dispatchRaw":     ClassRetentionDispatch,
		"retention.(*Service).update retention.(*Service).dispatchDerived": ClassRetentionDerived,
		"retention.(*Service).update retention.(*Service).Handle":          ClassRetentionOther,
		"retention.(*Metadata).Step":                                       ClassMetadata,
		"archive.(*Archiver).Step":                                         ClassArchive,
		"action.(*Service).Dispatch":                                       ClassAction,
		"work.Renew":                                                       ClassWork,
		"main.main":                                                        ClassOther,
	} {
		if got := classify(chain); got != want {
			t.Errorf("%s: %s, want %s", chain, got, want)
		}
	}
}
