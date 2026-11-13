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

// A grouped journal's oldest event normally outlives the age limit by up to
// one group span. Health follows the group's own due time instead.
func TestJournalHealthJudgesGroupedHistoryByItsGroup(t *testing.T) {
	now := time.Now()
	old := now.Add(-150 * time.Second) // 90 s past a 60 s limit
	due := now.Add(20 * time.Second)
	js := store.JournalState{Head: 100, Floor: 10, AccountingEnabled: true, AccountingComplete: true, RetainSeconds: 60, OldestRetainedAt: &old, GroupedAgeDueAt: &due, GroupedAgeLimitSeconds: 60}
	if h := journalHealth(js, now); h.Status != "ok" || !strings.Contains(h.Detail, "retires by whole group 60s after the group seals") {
		t.Fatalf("normal group overrun reported as a breach: %+v", h)
	}
	due = now.Add(-journalGroupOverdueAfter + time.Second)
	if h := journalHealth(js, now); h.Status != "ok" {
		t.Fatalf("a group due moments ago flapped the status: %+v", h)
	}
	due = now.Add(-journalGroupOverdueAfter - time.Second)
	if h := journalHealth(js, now); h.Status != "degraded" || !strings.Contains(h.Detail, "history exceeds limits") {
		t.Fatalf("an overdue group must be reported: %+v", h)
	}
	// The byte limit is judged as before.
	due = now.Add(time.Hour)
	js.RetainBytes, js.ValueBytes = 1000, 1001
	if h := journalHealth(js, now); h.Status != "degraded" {
		t.Fatalf("byte overrun hidden: %+v", h)
	}
}
