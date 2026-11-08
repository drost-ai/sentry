package store

import (
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

func TestPendingSelectionHistogramIsBoundedAndExact(t *testing.T) {
	var counters pendingScanCounters
	counts := []int{0, 1, 2, 3, 4, 5, 8, 9, 4096}
	for _, n := range counts {
		counters.selection(n)
	}
	s := counters.snapshot()
	var samples uint64
	for _, n := range s.SelectedGroupsHistogram {
		samples += n
	}
	if samples != uint64(len(counts)) || s.Pages != samples || s.ZeroSelectedPages != 1 || s.SelectedGroupsHistogram[0] != 1 || s.SelectedGroupsHistogram[1] != 1 || s.SelectedGroupsHistogram[3] != 2 || s.SelectedGroupsHistogram[13] != 1 {
		t.Fatal(s)
	}
}
func TestPendingScanStatisticsSeparateReadAndWriterAttempts(t *testing.T) {
	s, ids, groups := keyFilterFixture(t)
	if err := s.Update(func(tx *Tx) error {
		for _, id := range ids {
			if err := tx.PutRelatedRaw("custody_pending", "pending/"+id, bucketRecords, id, []byte("queued")); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	certifyKeyGroups(t, s, groups)
	read := func(tx *Tx) error {
		return tx.scanCommitted("custody_pending", catalog.ScanOptions{}, func([]byte, []byte) error { return nil })
	}
	before := s.GroupKeyRoutingStatistics()
	if err := s.View(read); err != nil {
		t.Fatal(err)
	}
	middle := s.GroupKeyRoutingStatistics()
	if middle.PendingReader.Plans <= before.PendingReader.Plans || middle.PendingWriter.Plans != before.PendingWriter.Plans {
		t.Fatal("read attribution mixed into writer", before, middle)
	}
	if err := s.Update(read); err != nil {
		t.Fatal(err)
	}
	after := s.GroupKeyRoutingStatistics()
	if after.PendingWriter.Plans <= middle.PendingWriter.Plans || after.PendingReader.Plans != middle.PendingReader.Plans || after.PendingWriter.Pages == 0 || after.PendingWriter.RegistryNanos == 0 || after.PendingWriter.NativeNanos == 0 {
		t.Fatal("writer attempt missing or mixed", middle, after)
	}
}
