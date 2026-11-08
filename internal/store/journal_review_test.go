package store

import (
	"context"
	"errors"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
)

func TestReviewJournalRangeBinaryCompleteness(t *testing.T) {
	checks := 0
	for _, first := range []uint64{1, 2, 127, 128, 255, 256, 1 << 32, 1 << 63, ^uint64(0) - 2} {
		for count := uint64(1); count <= 3; count++ {
			last := first + count - 1
			h := journalRangeHead{First: first, Last: last, Count: count}
			bounds := [][]byte{nil, {}, {0}, {0xff}, {0xff, 0xff}, []byte(seqKey(first)), []byte(seqKey(last))}
			for _, key := range [][]byte{[]byte(seqKey(first)), []byte(seqKey(last))} {
				for n := 1; n <= 8; n++ {
					bounds = append(bounds, append([]byte(nil), key[:n]...))
				}
				bounds = append(bounds, append(append([]byte(nil), key...), 0))
			}
			for _, prefix := range bounds {
				for _, start := range bounds {
					for _, reverse := range []bool{false, true} {
						for _, exclusive := range []bool{false, true} {
							o := catalog.ScanOptions{Prefix: prefix, Start: start, Reverse: reverse, Exclusive: exclusive}
							intersects := h.intersects(o)
							for seq := first; ; seq++ {
								if catalog.InScanRange([]byte(seqKey(seq)), o) && !intersects {
									t.Fatalf("excluded actual key: first=%d last=%d seq=%d opts=%+v", first, last, seq, o)
								}
								if seq == last {
									break
								}
							}
							checks++
						}
					}
				}
			}
		}
	}
	t.Logf("checked %d binary range/prefix/direction combinations", checks)
}

func TestReviewJournalCachedHeadRechecksRestoreHistory(t *testing.T) {
	s, groups := journalRangeFixture(t, 2)
	p, err := s.PrepareJournalRange(context.Background(), groups[0].ID)
	if err != nil || p == nil {
		t.Fatal(p, err)
	}
	if err := s.PublishJournalRange(p, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.View(func(tx *Tx) error {
		plan, enabled, err := tx.journalScanPlan(bucketJournal)
		if err != nil {
			return err
		}
		if !enabled || len(plan) != 2 || plan[0].head == nil {
			t.Fatal("head did not enter authenticated cache")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *Tx) error {
		_, err := tx.BeginRestoreGeneration(RestorePoint{RestoreID: "rs_review_journalhistory"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PublishJournalRange(p, func(*Tx) error { return nil }); !errors.Is(err, catalog.ErrGroupChanged) {
		t.Fatal("discarded-history range published", err)
	}
	if err := s.View(func(tx *Tx) error {
		plan, _, err := tx.journalScanPlan(bucketJournal)
		if err != nil {
			return err
		}
		for _, c := range plan {
			if c.head != nil {
				t.Fatal("cached old history remained valid", c.id)
			}
		}
		if len(tx.journalScanIDs(plan, catalog.ScanOptions{Prefix: []byte(seqKey(999))})) != 2 {
			t.Fatal("old history excluded a group rather than falling back")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	current, err := s.PrepareJournalRange(context.Background(), groups[0].ID)
	if err != nil || current == nil {
		t.Fatal("current-history recertification unavailable", current, err)
	}
	if err := s.PublishJournalRange(current, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
}
