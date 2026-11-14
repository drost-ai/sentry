package retention_test

import (
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
)

// Archiving a grouped exchange must not cost a search of every group for
// each of its bodies. The archiver reads each claimed member where its claim
// says it is, and opens a body beside its record row. This bounds the
// searches of the live groups made while archiving; before the placed read
// there were two per body, each costing time in proportion to the number of
// live groups (the aged reference run on the grouped layout fell an hour
// behind on archive custody).
func TestArchivingGroupedHTTPDoesNotSearchEveryGroupPerBody(t *testing.T) {
	const others, members = 24, 40
	period := int64(others+8) * 10
	f := newHTTPLifecycleSlots(t, period, period, 256)
	// Other groups, archived and still live (their periods are long).
	for range others {
		f.admit(2)
		f.e.advance(time.Duration(f.cfg.BucketSeconds) * time.Second)
		f.step()
	}
	ids := f.admit(members)
	f.e.advance(time.Duration(f.cfg.BucketSeconds) * time.Second)
	archived := func() bool {
		// Two probes a step, so the test's own reads stay small beside
		// the archiver's (the last admitted member is claimed last).
		for _, id := range []string{ids[len(ids)-1], ids[0]} {
			obs, found, err := f.e.st.Observation(id)
			if err != nil || !found {
				t.Fatalf("observation %s: %v", id, err)
			}
			if obs.Durability.Archive != contract.ArchiveCommitted {
				return false
			}
		}
		return true
	}
	before := f.e.st.GroupSearches()
	steps := 0
	for !archived() {
		if steps++; steps > 40 {
			t.Fatal("the exchanges were not archived")
		}
		f.step()
		f.e.advance(time.Second)
	}
	// Each exchange has one body. Searching for the record once per body
	// read (twice, before the placed read) would be at least one search per
	// exchange; the test's own probes add two a step.
	searches := f.e.st.GroupSearches() - before
	t.Logf("%d searches of the live groups over %d steps while archiving %d exchanges with %d other groups live", searches, steps, members, others)
	if searches > uint64(members)/2+uint64(steps+1)*4 {
		t.Fatalf("%d searches of the live groups to archive %d exchanges: the archiver is looking for members it was told the place of", searches, members)
	}
}
