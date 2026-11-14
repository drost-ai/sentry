package retention_test

import (
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/store"
)

// The grouped HTTP layout is refused with more slots than its lookup cost
// was measured for; the ordinary layout keeps the general bound.
func TestGroupedHTTPRefusesMoreSlotsThanMeasured(t *testing.T) {
	for _, grouped := range []bool{true, false} {
		e := newEnv(t)
		e.groupedHTTP = grouped
		e.journal = store.JournalLimits{RetainSeconds: 3600}
		e.reopen()
		cfg := store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256,
			BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 120, JournalSeconds: 3600, HistorySeconds: 300, Slots: store.MaxGroupedHTTPSlots + 1, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 8, MaxProtectedBytes: 16 << 20}
		err := e.st.ConfigureEvidenceGroups(cfg)
		if grouped && (err == nil || !strings.Contains(err.Error(), "grouped HTTP evidence supports at most")) {
			t.Fatalf("grouped HTTP accepted %d slots: %v", cfg.Slots, err)
		}
		if !grouped && err != nil {
			t.Fatalf("the ordinary layout refused %d slots: %v", cfg.Slots, err)
		}
	}
}
