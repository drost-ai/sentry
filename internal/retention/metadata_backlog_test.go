package retention_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/retention"
)

func TestMetadataOnlyAcceleratesCommittedProductiveBacklog(t *testing.T) {
	for _, slow := range []bool{false, true} {
		t.Run(fmt.Sprintf("slow_writer=%v", slow), func(t *testing.T) {
			checkMetadataProductiveBacklog(t, slow)
		})
	}
}

func checkMetadataProductiveBacklog(t *testing.T, slow bool) {
	e := newEnv(t)
	const records = 160
	for i := 0; i < records; i++ {
		e.commitInline(fmt.Sprintf("/scheduled-history/%d", i), []byte("body"))
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	m := metadataService(t, e, 60)
	var hold func() error
	if slow {
		// Force the supported minimum batch regardless of machine load. This
		// is injected writer occupancy, not a longer wait for completion.
		hold = func() error { time.Sleep(55 * time.Millisecond); return nil }
		m.BeforeCommit = hold
	}
	metadataSteps(t, m, 6) // index setup, inside the lookup horizon
	e.advance(61 * time.Second)
	// A full continuation containing unsettled rows is not productive.
	var st retention.MetadataStats
	var err error
	for i := 0; i < 4; i++ {
		st, err = m.Step()
		if err != nil {
			t.Fatal(err)
		}
	}
	if st.CompactedOutcomes != 0 || st.Unsettled == 0 {
		t.Fatalf("unsettled scan %+v", st)
	}
	if s := m.Scheduling(); s.ProductiveBacklog || s.NextDelay < 100*time.Millisecond {
		t.Fatalf("unproductive scan accelerated %+v", s)
	}
	settleAll(t, e)
	before, err := m.Stats()
	if err != nil {
		t.Fatal(err)
	}
	schedule := m.Scheduling()
	abort := errors.New("metadata commit refused")
	m.BeforeCommit = func() error { return abort }
	if _, err := m.Step(); !errors.Is(err, abort) {
		t.Fatalf("failure: %v", err)
	}
	if got := m.Scheduling(); got != schedule {
		t.Fatal("aborted pass published scheduling progress")
	}
	after, err := m.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if after.CompactedOutcomes != before.CompactedOutcomes {
		t.Fatal("aborted pass published compaction")
	}
	m.BeforeCommit = hold
	productive := false
	// Each record has two outcomes. A pass may shrink to eight outcomes,
	// and the existing cursor can require one wrap before a full drain.
	// Eight passes incorrectly assumed a minimum of forty outcomes/pass.
	const maxPasses = 2*(2*records/8) + 4
	if slow && m.Scheduling().NextBatch != 8 {
		t.Fatalf("slow-writer fixture did not reach the minimum: %+v", m.Scheduling())
	}
	for i := 0; i < maxPasses; i++ {
		st, err = m.Step()
		if err != nil {
			t.Fatal(err)
		}
		s := m.Scheduling()
		if s.ProductiveBacklog {
			productive = true
			if st.CompactedOutcomes <= before.CompactedOutcomes {
				t.Fatal("backlog without committed progress")
			}
			if s.NextDelay < 2*s.Hold || s.NextDelay < 10*time.Millisecond {
				t.Fatalf("no yield budget %+v", s)
			}
			if s.Hold < 50*time.Millisecond && s.NextDelay >= 100*time.Millisecond {
				t.Fatalf("old idle cap still used %+v", s)
			}
		}
		if st.CompactedOutcomes == 2*records {
			break
		}
	}
	if !productive || st.CompactedOutcomes != 2*records {
		t.Fatalf("did not drain bounded productive passes: %+v productive%v", st, productive)
	}
	if _, err := m.Step(); err != nil {
		t.Fatal(err)
	}
	if s := m.Scheduling(); s.ProductiveBacklog || s.NextDelay < 100*time.Millisecond {
		t.Fatalf("finished queue did not return to idle pacing %+v", s)
	}
}
