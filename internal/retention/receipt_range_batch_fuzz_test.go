package retention

import (
	"encoding/binary"
	"sort"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

func FuzzReceiptRangeMerge(f *testing.F) {
	f.Add([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	f.Add(make([]byte, 128))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 2048 {
			return
		}
		var lists [2][]contract.SequenceRun
		for i := 0; i+16 <= len(b); i += 16 {
			a, z := binary.BigEndian.Uint64(b[i:i+8]), binary.BigEndian.Uint64(b[i+8:i+16])
			if a > z {
				a, z = z, a
			}
			lists[(i/16)%2] = append(lists[(i/16)%2], contract.SequenceRun{From: a, To: z})
		}
		for i := range lists {
			sort.Slice(lists[i], func(a, b int) bool { return lists[i][a].From < lists[i][b].From })
			var disjoint []contract.SequenceRun
			for _, r := range lists[i] {
				if len(disjoint) == 0 || r.From > disjoint[len(disjoint)-1].To {
					disjoint = append(disjoint, r)
				}
			}
			lists[i] = disjoint
		}
		want := false
		for _, a := range lists[0] {
			for _, b := range lists[1] {
				if a.From <= b.To && b.From <= a.To {
					want = true
				}
			}
		}
		if got := sortedRangesOverlap(lists[0], lists[1]); got != want {
			t.Fatalf("range merge differs from pairwise oracle: %+v %+v got%v want%v", lists[0], lists[1], got, want)
		}
	})
}
