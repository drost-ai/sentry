package retention

import (
	"testing"
	"time"
)

func TestMetadataDelayReservesTimeAndNeverOverflows(t *testing.T) {
	for _, hold := range []time.Duration{0, time.Millisecond, 20 * time.Millisecond, 49 * time.Millisecond, 80 * time.Millisecond, time.Second} {
		for _, productive := range []bool{false, true} {
			got := metadataDelay(hold, productive)
			if got < 2*hold || got < 10*time.Millisecond {
				t.Fatalf("hold%s productive%v delay%s", hold, productive, got)
			}
			if !productive && got < metadataIdleDelay {
				t.Fatal("idle scan spins")
			}
			if productive && hold < 50*time.Millisecond && got >= metadataIdleDelay {
				t.Fatal("fixed idle delay still caps productive backlog")
			}
		}
	}
	const largest = time.Duration(1<<63 - 1)
	if got := metadataDelay(largest, true); got != largest {
		t.Fatalf("duration overflow: %s", got)
	}
}
