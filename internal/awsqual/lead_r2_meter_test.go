package awsqual

import (
	"errors"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLeadR2MeterReservesIncomingStorage(t *testing.T) {
	now := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	m := &Meter{Prices: Prices{PutPer1000: 0.005, GetPer1000: 0.0004, GBMonth: 0.73, KMSPer10000: 0.03, HoursInMonth: 730}, CeilingUSD: 0.0002, WindowEnd: now.Add(time.Hour), MaxRequests: 100, Now: func() time.Time { return now }}
	// Metadata-only arithmetic check; no body is allocated or sent and no network is used.
	req := httptest.NewRequest("PUT", "http://fixture.invalid/owned/run/segment", nil)
	req.ContentLength = 1 << 30
	if err := m.admit("writer", req); !errors.Is(err, ErrCeiling) {
		t.Fatalf("incoming storage accepted before cost reservation: err=%v projected=%.6f ceiling=%.6f", err, m.estimate(now, ""), m.CeilingUSD)
	}
}
