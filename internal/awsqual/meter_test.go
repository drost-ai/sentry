package awsqual

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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
