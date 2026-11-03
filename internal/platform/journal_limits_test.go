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
