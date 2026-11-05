package platform

import (
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/store"
)

func TestJournalHealthShowsRefusalBelowTheCap(t *testing.T) {
	js := store.JournalState{AccountingEnabled: true, AccountingComplete: true, ValueBytes: 3000, RetainBytes: 3500, HardCapBytes: 4096, ProducerBudgetBytes: 3584, RecentAdmissionRefusal: true, RefusedEventBytes: 1200}
	h := journalHealth(js, time.Now())
	if h.Status != "degraded" || !strings.Contains(h.Detail, "recent journal refusal") {
		t.Fatalf("insufficient headroom incorrectly healthy: %+v", h)
	}
	js.RecentAdmissionRefusal = false
	if h := journalHealth(js, time.Now()); h.Status != "ok" {
		t.Fatalf("cooled-down pressure alone stayed degraded: %+v", h)
	}
}

func TestJournalHealthDoesNotInventConsumerLag(t *testing.T) {
	now := time.Now()
	old := now.Add(-2 * time.Minute)
	js := store.JournalState{Head: 100, Floor: 10, AccountingEnabled: true, AccountingComplete: true, RetainSeconds: 60, OldestRetainedAt: &old, Consumers: []store.ConsumerState{{Name: "detector", Checkpoint: 100}}}
	h := journalHealth(js, now)
	if h.Status != "degraded" || !strings.Contains(h.Detail, "maintenance capacity") || !strings.Contains(h.Detail, "detector at 100") {
		t.Fatalf("overdue maintenance not reported: %+v", h)
	}
	if strings.Contains(h.Detail, "catch up") || strings.Contains(h.Detail, "keeps every event") {
		t.Fatalf("health invented a cause or retention promise: %+v", h)
	}
	js.LagDegradedAfter = time.Second
	js.Consumers[0].Checkpoint = 50
	js.Consumers[0].LagAge = 30 * time.Second
	if h := journalHealth(js, now); h.Status != "degraded" || !strings.Contains(h.Detail, "lag 30s") {
		t.Fatalf("real consumer lag hidden: %+v", h)
	}
}
