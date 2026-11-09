package q01bench

import (
	"testing"
	"time"
)

func TestSensorBaseOffersMeetConfiguredRationalRate(t *testing.T) {
	for _, rate := range []int{1, 7, 20, 765, 20000} {
		cumulative := 0
		for n := 0; n < 400; n++ {
			for p := range producers {
				q := sensorBaseQuota(rate, p, uint64(n))
				if q < 0 {
					t.Fatal("negative quota")
				}
				cumulative += q
			}
			want := int(int64(n+1) * int64(rate) * int64(batchInterval) / int64(time.Second))
			if cumulative != want {
				t.Fatalf("rate%d tick%d: offered%d want%d", rate, n, cumulative, want)
			}
		}
	}
	old := 765 / producers * int(batchInterval) / int(time.Second) * producers * int(time.Second/batchInterval)
	if old != 760 {
		t.Fatal("negative-control preimage changed", old)
	}
}
func TestOfferedScheduleRefusesSilentLossAndHonorsStop(t *testing.T) {
	stop := make(chan struct{})
	if _, ready, err := awaitOffer(stop, time.Now().Add(-2*maxOfferScheduleLag)); err == nil || ready {
		t.Fatal("silently accepted lost scheduled offers", ready, err)
	}
	close(stop)
	if _, ready, err := awaitOffer(stop, time.Now().Add(time.Hour)); err != nil || ready {
		t.Fatal("stopped schedule offered work", ready, err)
	}
	if _, ready, err := awaitOffer(make(chan struct{}), time.Now().Add(-time.Millisecond)); err != nil || !ready {
		t.Fatal("bounded catch-up discarded an offer", ready, err)
	}
}
