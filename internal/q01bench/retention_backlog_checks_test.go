package q01bench

import (
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestPendingConsumersArchiveAndBlockedIntentsRemainInBacklog(t *testing.T) {
	now := time.Now()
	s := snapshot{Retention: retention.Stats{RawExpired: 60, DerivedExpired: 55}, Blocked: 100, Deferred: map[string]int{
		"raw/held": 3, "raw/preserved": 2, "raw/archive_pending": 7, "raw/consumer_pending": 8, "raw/late_arrival": 11, "raw/unknown_reason": 4, "derived/held": 13,
	}}
	s.setRetentionCounts()
	if s.Ret.Excluded != 5 {
		t.Fatalf("operational backlog was excluded: %+v", s.Ret)
	}
	var records []completion
	for n := 0; n < 100; n++ {
		records = append(records, completion{Observed: now.Add(-2 * time.Hour)})
	}
	got := retentionAccount(eachOf(records), time.Minute, window{Start: now, End: now.Add(time.Minute)}, retentionSnap{}, s.Ret)
	if got.BacklogAtEnd != 35 || got.RawExpired != 60 || got.DerivedExpired != 55 {
		t.Fatalf("wrong remaining raw work: %+v", got)
	}
}

func TestRetentionMeasurementRefusesUnreadableState(t *testing.T) {
	env := testenv.Start(t, testenv.Options{NoGateway: true})
	b := &bench{t: t, env: env}
	env.StopPlatform()
	if _, _, err := b.retentionState(); err == nil {
		t.Fatal("unreadable retention state became an empty queue")
	}
}
