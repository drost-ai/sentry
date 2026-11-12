package q01bench

import (
	"encoding/hex"
	"math"
	"strings"
	"time"
)

// completionLog retains every record completion the journal observer saw, in
// fixed-size entries. The observer runs inside the measured container, so its
// memory is taken from the limit under qualification: retaining a completion
// struct and a map entry with string keys for each of several million events
// held about 2 GiB (aged run e10-aged-diagnostic-385f8c8-a). Nothing is
// sampled, dropped or rounded: each entry keeps the exact identity, sequence
// and nanosecond times, and each() yields the same completion values that
// were added, in order.
type completionLog struct {
	chunks   [][]packedCompletion
	n        int
	kinds    []string
	statuses []string
	plain    map[int]string // keys that are not canonical evidence IDs
}

type packedCompletion struct {
	id                      [16]byte
	seq                     uint64
	observed, done, visible int64
	kind, status            uint8
	plain                   bool
}

const completionChunk = 1 << 15

func packTime(t time.Time) int64 {
	if t.IsZero() {
		return math.MinInt64
	}
	return t.UnixNano()
}

func unpackTime(v int64) time.Time {
	if v == math.MinInt64 {
		return time.Time{}
	}
	return time.Unix(0, v).UTC()
}

// evidenceKey packs a canonical evidence ID ("ev1_" and 32 lower-case hex
// digits) into its 16 bytes.
func evidenceKey(key string) (id [16]byte, ok bool) {
	if len(key) != 36 || !strings.HasPrefix(key, "ev1_") || strings.ToLower(key[4:]) != key[4:] {
		return id, false
	}
	if _, err := hex.Decode(id[:], []byte(key[4:])); err != nil {
		return [16]byte{}, false
	}
	return id, true
}

func intern(table *[]string, v string) uint8 {
	for i, s := range *table {
		if s == v {
			return uint8(i)
		}
	}
	if len(*table) == math.MaxUint8 {
		panic("completion log: too many distinct labels")
	}
	*table = append(*table, v)
	return uint8(len(*table) - 1)
}

func (l *completionLog) add(c completion) {
	p := packedCompletion{seq: c.Seq, observed: packTime(c.Observed), done: packTime(c.Done), visible: packTime(c.VisibleAt),
		kind: intern(&l.kinds, c.Kind), status: intern(&l.statuses, c.Completeness)}
	if id, ok := evidenceKey(c.Key); ok {
		p.id = id
	} else {
		p.plain = true
		if l.plain == nil {
			l.plain = map[int]string{}
		}
		l.plain[l.n] = c.Key
	}
	if len(l.chunks) == 0 || len(l.chunks[len(l.chunks)-1]) == completionChunk {
		l.chunks = append(l.chunks, make([]packedCompletion, 0, completionChunk))
	}
	last := len(l.chunks) - 1
	l.chunks[last] = append(l.chunks[last], p)
	l.n++
}

func (l *completionLog) len() int { return l.n }

func (l *completionLog) each(fn func(completion)) {
	i := 0
	for _, chunk := range l.chunks {
		for _, p := range chunk {
			c := completion{Kind: l.kinds[p.kind], Seq: p.seq, Observed: unpackTime(p.observed), Done: unpackTime(p.done), VisibleAt: unpackTime(p.visible), Completeness: l.statuses[p.status]}
			if p.plain {
				c.Key = l.plain[i]
			} else {
				c.Key = "ev1_" + hex.EncodeToString(p.id[:])
			}
			fn(c)
			i++
		}
	}
}

// seenCounts counts record events per evidence ID, compactly for canonical
// IDs. A count above one is a duplicate record event.
type seenCounts struct {
	ids   map[[16]byte]uint32
	plain map[string]int
}

func (s *seenCounts) note(key string) {
	if id, ok := evidenceKey(key); ok {
		if s.ids == nil {
			s.ids = map[[16]byte]uint32{}
		}
		s.ids[id]++
		return
	}
	if s.plain == nil {
		s.plain = map[string]int{}
	}
	s.plain[key]++
}

func (s *seenCounts) count(key string) int {
	if id, ok := evidenceKey(key); ok {
		return int(s.ids[id])
	}
	return s.plain[key]
}

func (s *seenCounts) each(fn func(key string, n int)) {
	for id, n := range s.ids {
		fn("ev1_"+hex.EncodeToString(id[:]), int(n))
	}
	for key, n := range s.plain {
		fn(key, n)
	}
}

// eachOf adapts a slice of completions to the iterator the accounts take.
func eachOf(records []completion) func(func(completion)) {
	return func(fn func(completion)) {
		for _, c := range records {
			fn(c)
		}
	}
}

// eachRecord yields every record completion: those a test placed in
// b.records, then the observer's log.
func (b *bench) eachRecord(fn func(completion)) {
	for _, c := range b.records {
		fn(c)
	}
	b.recordLog.each(fn)
}

// eachSensor yields the sensor completions among them.
func (b *bench) eachSensor(fn func(completion)) {
	for _, c := range b.sensor {
		fn(c)
	}
	b.recordLog.each(func(c completion) {
		if c.Kind == kindSensor {
			fn(c)
		}
	})
}

// seenCount is how many record events named key (tests may seed b.seenID).
func (b *bench) seenCount(key string) int { return b.seenID[key] + b.seen.count(key) }
