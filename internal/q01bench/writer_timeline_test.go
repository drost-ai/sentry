package q01bench

import (
	"sort"
	"time"
)

type writerInterval struct {
	Start                     time.Time      `json:"start"`
	End                       time.Time      `json:"end"`
	Samples                   int            `json:"samples"`
	Classes                   map[string]int `json:"query_classes"`
	States                    map[string]int `json:"states"`
	Missing, Multiple, Errors int
}

// Retains fixed labels and counters only, never SQL/bind values. The bound
// covers the declared warmup/measurement bounds and at most two minutes of
// explicit aged-cohort preparation, at one-second resolution.
type writerTimeline struct {
	start        time.Time
	width        time.Duration
	intervals    map[int]*writerInterval
	overflow     int
	maxIntervals int
}

func (t *writerTimeline) add(at time.Time, class, state string, matches int, failed bool) {
	if t.width <= 0 {
		return
	}
	n := int(at.Sub(t.start) / t.width)
	limit := t.maxIntervals
	if limit <= 0 || limit > 7321 && limit != 7921 {
		limit = 3601
	}
	if at.Before(t.start) || n < 0 || n >= limit {
		t.overflow++
		return
	}
	if t.intervals == nil {
		t.intervals = map[int]*writerInterval{}
	}
	x := t.intervals[n]
	if x == nil {
		x = &writerInterval{Start: t.start.Add(time.Duration(n) * t.width), End: t.start.Add(time.Duration(n+1) * t.width), Classes: map[string]int{}, States: map[string]int{}}
		t.intervals[n] = x
	}
	x.Samples++
	switch {
	case failed:
		x.Errors++
	case matches == 0:
		x.Missing++
	case matches != 1:
		x.Multiple++
	default:
		x.Classes[class]++
		x.States[state]++
	}
}
func (t *writerTimeline) result() []writerInterval {
	keys := make([]int, 0, len(t.intervals))
	for n := range t.intervals {
		keys = append(keys, n)
	}
	sort.Ints(keys)
	out := make([]writerInterval, 0, len(keys))
	for _, n := range keys {
		out = append(out, *t.intervals[n])
	}
	return out
}
