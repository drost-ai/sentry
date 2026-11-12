package q01bench

import (
	"fmt"
	"runtime"
	"testing"
	"time"
)

// The compact log must yield exactly the completions it was given, in order:
// canonical and non-canonical keys, every kind and completeness label, zero
// and nanosecond times, across chunk boundaries. Duplicate counts must match
// a plain map.
func TestCompletionLogYieldsExactlyWhatWasAdded(t *testing.T) {
	base := time.Date(2026, 11, 12, 7, 26, 55, 123456789, time.UTC)
	var want []completion
	plainCounts := map[string]int{}
	var log completionLog
	var seen seenCounts
	for i := 0; i < 2*completionChunk+17; i++ {
		c := completion{Kind: []string{kindSensor, kindHTTP, kindEscalation}[i%3], Seq: uint64(i + 1),
			Observed: base.Add(time.Duration(i) * 1001 * time.Nanosecond), Done: base.Add(time.Duration(i)*1001*time.Nanosecond + 7), VisibleAt: base.Add(time.Duration(i) * time.Microsecond),
			Completeness: []string{"", "complete", "partial"}[i%3]}
		switch {
		case i%97 == 0:
			c.Key = fmt.Sprintf("plain-key-%d", i)
		case i%89 == 0:
			c.Key = fmt.Sprintf("ev1_%032X", i) // upper case is not canonical
		default:
			c.Key = fmt.Sprintf("ev1_%032x", i/2) // every ID twice
		}
		if i%101 == 0 {
			c.Done, c.VisibleAt = time.Time{}, time.Time{}
		}
		want = append(want, c)
		log.add(c)
		seen.note(c.Key)
		plainCounts[c.Key]++
	}
	if log.len() != len(want) {
		t.Fatal("length", log.len(), len(want))
	}
	i := 0
	log.each(func(got completion) {
		w := want[i]
		if got.Kind != w.Kind || got.Key != w.Key || got.Seq != w.Seq || got.Completeness != w.Completeness ||
			!got.Observed.Equal(w.Observed) || !got.Done.Equal(w.Done) || !got.VisibleAt.Equal(w.VisibleAt) ||
			got.Done.IsZero() != w.Done.IsZero() || got.VisibleAt.IsZero() != w.VisibleAt.IsZero() ||
			got.Observed.UnixNano() != w.Observed.UnixNano() {
			t.Fatalf("entry %d differs:\n got %+v\nwant %+v", i, got, w)
		}
		i++
	})
	if i != len(want) {
		t.Fatal("yielded", i)
	}
	for key, n := range plainCounts {
		if seen.count(key) != n {
			t.Fatal("duplicate count", key, seen.count(key), n)
		}
	}
	total := 0
	seen.each(func(key string, n int) {
		if plainCounts[key] != n {
			t.Fatal("enumerated count", key, n)
		}
		total++
	})
	if total != len(plainCounts) {
		t.Fatal("enumerated identities", total, len(plainCounts))
	}
}

// The reason for the log: its retained size per completion is bounded well
// below the structures it replaces.
func TestCompletionLogRetainedSizeIsBounded(t *testing.T) {
	const n = 1 << 20
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	log, seen := &completionLog{}, &seenCounts{}
	at := time.Unix(1794468415, 0)
	for i := 0; i < n; i++ {
		key := fmt.Sprintf("ev1_%032x", i)
		log.add(completion{Kind: kindSensor, Key: key, Seq: uint64(i + 1), Observed: at, Done: at, VisibleAt: at})
		seen.note(key)
	}
	per := float64(heap()-before) / n
	runtime.KeepAlive(log)
	runtime.KeepAlive(seen)
	t.Logf("retained %.0f bytes per completion including its duplicate count", per)
	if per > 130 {
		t.Fatalf("retained %.0f bytes per completion; the observer must stay compact", per)
	}
}
