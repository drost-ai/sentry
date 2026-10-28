package awsqual

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		method, url, target, want string
	}{
		{"PUT", "https://b.s3.us-west-2.amazonaws.com/q/run/seg/a.dsa", "", ClassPut},
		{"POST", "https://b.s3.us-west-2.amazonaws.com/q/run/seg/a.dsa?uploads", "", ClassPut},
		{"GET", "https://b.s3.us-west-2.amazonaws.com/?versions&prefix=q/", "", ClassPut},
		{"GET", "https://b.s3.us-west-2.amazonaws.com/?list-type=2", "", ClassPut},
		{"GET", "https://b.s3.us-west-2.amazonaws.com/q/run/seg/a.dsa?versionId=v", "", ClassGet},
		{"HEAD", "https://b.s3.us-west-2.amazonaws.com/q/run/seg/a.dsa", "", ClassGet},
		{"DELETE", "https://b.s3.us-west-2.amazonaws.com/q/run/seg/a.dsa?versionId=v", "", ClassDelete},
		{"POST", "https://kms.us-west-2.amazonaws.com/", "TrentService.GenerateDataKey", ClassKMS},
		{"POST", "http://127.0.0.1:9/", "TrentService.Decrypt", ClassKMS},
		{"POST", "https://sts.us-west-2.amazonaws.com/", "", ClassSTS},
	} {
		r := httptest.NewRequest(c.method, c.url, nil)
		if c.target != "" {
			r.Header.Set("X-Amz-Target", c.target)
		}
		if got := Classify(r); got != c.want {
			t.Errorf("%s %s: %s, want %s", c.method, c.url, got, c.want)
		}
	}
}

// SC-17 preparation (SL-07): the meter estimates spend from the supplied
// prices and refuses requests beyond the ceiling, the window or the cap,
// except cleanup, and reports what it counted and refused.
func TestMeterBoundsAndReport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }))
	defer srv.Close()
	now := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	m := &Meter{Prices: Prices{PutPer1000: 5, GetPer1000: 0.4, GBMonth: 0.023, KMSPer10000: 0.03}, CeilingUSD: 0.1001, WindowEnd: now.Add(time.Hour), MaxRequests: 100, Now: func() time.Time { return now }}
	c := &http.Client{Transport: m.Transport("writer", nil)}
	put := func() error {
		req, _ := http.NewRequest("PUT", srv.URL+"/q/run/seg/a.dsa", strings.NewReader(strings.Repeat("x", 1024)))
		resp, err := c.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	// USD 0.005 per PUT and a cleanup reserve of 16 PUTs (USD 0.08): the
	// fifth would exceed USD 0.1001.
	for i := 0; i < 4; i++ {
		if err := put(); err != nil {
			t.Fatalf("put %d: %v", i, err)
		}
	}
	if err := put(); !errors.Is(err, ErrCeiling) {
		t.Fatalf("put beyond the ceiling: %v", err)
	}
	// Cleanup is always allowed and counted.
	m.Cleanup()
	req, _ := http.NewRequest("DELETE", srv.URL+"/q/run/seg/a.dsa?versionId=v", nil)
	if resp, err := c.Do(req); err != nil {
		t.Fatalf("cleanup request refused: %v", err)
	} else {
		resp.Body.Close()
	}
	if err := put(); err != nil {
		t.Fatalf("a request during cleanup: %v", err)
	}
	now = now.Add(30 * time.Minute)
	m.Emptied()
	rep := m.Report()
	if rep.Requests[ClassPut] != 5 || rep.Requests[ClassDelete] != 1 || rep.RequestsByRole["writer"][ClassPut] != 5 || rep.BytesPut != 5*1024 || len(rep.Refused) != 1 || rep.EstimatedUSD < 0.025 || rep.StoredGBHours <= 0 {
		t.Fatalf("report %+v", rep)
	}
	// The window and the request cap bound a run too.
	w := &Meter{Prices: m.Prices, CeilingUSD: 10, WindowEnd: now.Add(-time.Second), MaxRequests: 100, Now: func() time.Time { return now }}
	if err := w.admit("reader", httptest.NewRequest("GET", srv.URL+"/q/run/x", nil)); !errors.Is(err, ErrCeiling) || !strings.Contains(err.Error(), "window") {
		t.Fatalf("after the window: %v", err)
	}
	capped := &Meter{Prices: m.Prices, CeilingUSD: 10, WindowEnd: now.Add(time.Hour), MaxRequests: 2, Now: func() time.Time { return now }}
	for i := 0; i < 2; i++ {
		if err := capped.admit("reader", httptest.NewRequest("GET", srv.URL+"/q/run/x", nil)); err != nil {
			t.Fatal(err)
		}
	}
	if err := capped.admit("reader", httptest.NewRequest("GET", srv.URL+"/q/run/x", nil)); !errors.Is(err, ErrCeiling) || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("beyond the request cap: %v", err)
	}
	if (Prices{PutPer1000: 1}).Valid() == nil {
		t.Fatal("incomplete prices accepted")
	}
}

// SC-17 preparation (SL2-02): storage dominates. A write is admitted only
// if the storage it adds, held to the end of the window, fits; the write
// that would cross the ceiling is refused before it is counted or sent, and
// a smaller one still fits.
func TestMeterReservesStorageBeforeAdmission(t *testing.T) {
	now := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	// USD 0.73 per GB-month over 730 hours: USD 0.001 per GiB-hour. The
	// cleanup reserve is 16 PUTs at USD 0.000005.
	m := &Meter{Prices: Prices{PutPer1000: 0.005, GetPer1000: 0.0004, GBMonth: 0.73, KMSPer10000: 0.03, HoursInMonth: 730}, CeilingUSD: 0.0006, WindowEnd: now.Add(time.Hour), MaxRequests: 100, Now: func() time.Time { return now }}
	put := func(n int64) error {
		r := httptest.NewRequest("PUT", "http://fixture.invalid/q/run/seg/a.dsa", nil)
		r.ContentLength = n
		return m.admit("writer", r)
	}
	// 256 MiB for an hour: USD 0.00025 plus the PUT and the reserve.
	if err := put(256 << 20); err != nil {
		t.Fatal(err)
	}
	// Another 512 MiB would take the projection to USD 0.00075.
	if err := put(512 << 20); !errors.Is(err, ErrCeiling) {
		t.Fatalf("a write crossing the ceiling: %v", err)
	}
	if err := put(128 << 20); err != nil {
		t.Fatalf("a write that fits: %v", err)
	}
	if got := m.estimate(now, ""); got > m.CeilingUSD {
		t.Fatalf("admitted writes project USD %.6f over the USD %.6f ceiling", got, m.CeilingUSD)
	}
	// A write of unknown length cannot be reserved; in cleanup nothing is
	// refused.
	if err := put(-1); !errors.Is(err, ErrCeiling) || !strings.Contains(err.Error(), "unknown length") {
		t.Fatalf("a write of unknown length: %v", err)
	}
	m.Cleanup()
	if err := put(1 << 30); err != nil {
		t.Fatalf("cleanup refused: %v", err)
	}
	if rep := m.Report(); rep.Requests[ClassPut] != 3 || rep.BytesPut != (256+128+1024)<<20 {
		t.Fatalf("report %+v", rep)
	}
}

// SC-17 preparation (SL2-02): concurrent writers cannot together overshoot
// the ceiling: admission and reservation are one step.
func TestMeterConcurrentAdmission(t *testing.T) {
	now := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	m := &Meter{Prices: Prices{PutPer1000: 0.005, GetPer1000: 0.0004, GBMonth: 0.73, KMSPer10000: 0.03, HoursInMonth: 730}, CeilingUSD: 0.002, WindowEnd: now.Add(time.Hour), MaxRequests: 10000, Now: func() time.Time { return now }}
	var wg sync.WaitGroup
	var admitted atomic.Int64
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 16; j++ {
				r := httptest.NewRequest("PUT", "http://fixture.invalid/q/run/seg/a.dsa", nil)
				r.ContentLength = 64 << 20
				if m.admit("writer", r) == nil {
					admitted.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	got := m.estimate(now, "") + cleanupReserve*m.Prices.PutPer1000/1000
	// Each 64 MiB write projects USD 0.0000625 of storage plus USD 0.000005
	// for its PUT.
	if got > m.CeilingUSD || admitted.Load() == 0 || m.estimate(now, ClassPut)+64.0/1024*0.001+cleanupReserve*m.Prices.PutPer1000/1000 <= m.CeilingUSD {
		t.Fatalf("%d admitted: projection USD %.6f against USD %.6f", admitted.Load(), got, m.CeilingUSD)
	}
}
