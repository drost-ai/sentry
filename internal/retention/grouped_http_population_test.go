package retention_test

import (
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/store"
)

// At the bound on live HTTP groups no further group is opened: an exchange
// that would need one is stored in the ordinary layout, readable like any
// other, and counted. Exchanges keep being accepted afterwards.
func TestHTTPGroupPopulationBoundKeepsFurtherExchangesOrdinary(t *testing.T) {
	period := int64(store.MaxLiveHTTPGroups+8) * 10
	f := newHTTPLifecycleSlots(t, period, period, 512)
	before := f.e.st.GroupedHTTPAdmission()
	var last string
	for i := range store.MaxLiveHTTPGroups {
		last = f.admit(1)[0]
		if g := f.group(last); g == nil || g.Kind != store.GroupKindHTTP {
			t.Fatalf("exchange %d was not admitted to an HTTP group", i+1)
		}
		f.e.advance(time.Duration(f.cfg.BucketSeconds) * time.Second)
	}
	// The newest group is still open and inside its bucket for this one.
	f.e.advance(-time.Duration(f.cfg.BucketSeconds) * time.Second)
	same := f.admit(1)[0]
	if g, newest := f.group(same), f.group(last); g == nil || g.ID != newest.ID {
		t.Fatal("at the bound, an exchange that fits the open group was not admitted to it")
	}
	f.e.advance(time.Duration(f.cfg.BucketSeconds) * time.Second)
	var ordinary []string
	for range 3 {
		id := f.admit(1)[0]
		if g := f.group(id); g != nil {
			t.Fatalf("an HTTP group was opened beyond the bound of %d", store.MaxLiveHTTPGroups)
		}
		ordinary = append(ordinary, id)
		f.e.advance(time.Duration(f.cfg.BucketSeconds) * time.Second)
	}
	for _, id := range append(ordinary, last, same) {
		if observation, raw, tombstone := f.state(id); !observation || !raw || tombstone != nil {
			t.Fatalf("%s: observation %v, raw readable %v, tombstone %v", id, observation, raw, tombstone)
		}
	}
	after := f.e.st.GroupedHTTPAdmission()
	if got := after.PopulationFull - before.PopulationFull; got != 3 {
		t.Fatalf("%d exchanges counted as kept ordinary by the population bound, want 3", got)
	}
	if got := after.Grouped - before.Grouped; got != uint64(store.MaxLiveHTTPGroups)+1 {
		t.Fatalf("%d exchanges grouped, want %d", got, store.MaxLiveHTTPGroups+1)
	}
}
