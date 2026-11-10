package q01bench

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"testing"
	"time"
)

func postWindowLedger(t *testing.T, warm int) *bench {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ledger.jsonl")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	e := json.NewEncoder(f)
	rows := []ledgerLine{
		{K: "seal", Q: 1, N: warm, O: at(1).UnixNano(), Probe: 1},
		{K: "ack", Q: 1, N: warm, T: at(2).UnixNano()},
		{K: "seal", Q: uint64(warm + 1), N: 3, O: at(10).UnixNano(), Probe: uint64(warm + 2)},
		{K: "ack", Q: uint64(warm + 1), N: 3, T: at(12).UnixNano(), Bad: []uint64{uint64(warm + 3)}},
		{K: "seal", Q: uint64(warm + 4), N: 1, O: at(20).UnixNano()},
		{K: "ack", Q: uint64(warm + 4), N: 1, T: at(21).UnixNano()},
		{K: "h", ID: "warm-http", T: at(1).UnixNano(), R: at(11).UnixNano(), S: 200},
		{K: "h", ID: "new-http", T: at(12).UnixNano(), R: at(13).UnixNano(), S: 200},
		// Preserve the old multiplicity of duplicate request offers too.
		{K: "h", ID: "new-http", T: at(13).UnixNano(), R: at(14).UnixNano(), S: 200},
	}
	for _, r := range rows {
		if err := e.Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return &bench{ledgers: []string{p}, gcfg: genConfig{Installation: "fixture", Target: "demo-web"}, httpByReq: map[string]completion{}}
}

func TestPostWindowLedgerKeepsRequiredOffersWithoutExpandingWarmSensors(t *testing.T) {
	b := postWindowLedger(t, 50000)
	w := window{Start: at(10), End: at(20), StartSeq: 10, EndSeq: 20, DrainSeq: 25}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, last, err := b.readLedgersForWindow(&w)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 7 || !last.Equal(at(14)) {
		t.Fatalf("window offers=%d last=%v", len(got), last)
	}
	// The encoded warm batch has 50k members but must not allocate 50k
	// record structs/IDs and offers. This bound includes the scanner buffer.
	if n := after.TotalAlloc - before.TotalAlloc; n > 8<<20 {
		t.Fatalf("post expanded warm sensor population: allocated %d bytes", n)
	}
	var sensors, failed, probes, http int
	for _, o := range got {
		switch o.Kind {
		case kindSensor:
			sensors++
			if !o.At.Equal(w.Start) {
				t.Fatal("outside sensor offered window", o)
			}
			if o.Failed {
				failed++
			}
		case kindEscalation:
			probes++
		case kindHTTP:
			http++
		}
	}
	if sensors != 3 || failed != 1 || probes != 1 || http != 3 {
		t.Fatalf("sensor/failure/probe/HTTP changed: %d/%d/%d/%d", sensors, failed, probes, http)
	}
}

func TestPostWindowSelectionMatchesFullAccountingAcrossBoundariesAndReuse(t *testing.T) {
	b := postWindowLedger(t, 3)
	w := window{Start: at(10), End: at(20), StartSeq: 10, EndSeq: 20, DrainSeq: 25}
	full, _, err := b.readLedgers()
	if err != nil {
		t.Fatal(err)
	}
	small, _, err := b.readLedgersForWindow(&w)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range full {
		if o.Kind == kindHTTP {
			continue
		}
		seq := uint64(2)
		if !o.At.Before(w.Start) && o.At.Before(w.End) {
			seq = 12
		}
		c := completion{Kind: o.Kind, Key: o.Key, Seq: seq, Observed: o.At, Done: o.At.Add(time.Second)}
		if o.Kind == kindSensor {
			b.sensor = append(b.sensor, c)
		} else {
			b.escalated = append(b.escalated, c)
		}
	}
	// A warm sensor arriving in-window counts as an arrival, without an
	// in-window offer. A stale completion of a current ID remains visible.
	b.sensor = append(b.sensor, completion{Kind: kindSensor, Key: "late-warm", Seq: 11, Observed: at(1), Done: at(11)})
	for _, o := range small {
		if o.Kind == kindSensor {
			b.sensor = append(b.sensor, completion{Kind: kindSensor, Key: o.Key, Seq: 3, Observed: at(1), Done: at(2)})
			break
		}
	}
	b.httpEv = map[string]*httpEvidence{
		"warm-http": {Open: &completion{Key: "warm-open", Seq: 4, Observed: at(1)}, Final: &completion{Key: "warm-final", Seq: 14, Observed: at(1), Done: at(11)}},
		"new-http":  {Open: &completion{Key: "new-open", Seq: 13, Observed: at(12)}, Final: &completion{Key: "new-final", Seq: 21, Observed: at(12), Done: at(21)}},
		// No raw ledger offer: must never be counted as generator traffic.
		"background": {Final: &completion{Key: "background", Seq: 15, Observed: at(12), Done: at(13)}},
	}
	old := b.completions(full)
	current := b.completionsForWindow(small, &w)
	a, c := account(full, old, w), account(small, current, w)
	for _, x := range []map[string]*tally{a, c} {
		for _, v := range x {
			sort.Float64s(v.LatencyMS)
		}
	}
	if !reflect.DeepEqual(a, c) {
		t.Fatalf("full accounting=%+v selected=%+v", a, c)
	}
	http := 0
	for _, v := range current {
		if v.Kind == kindHTTP {
			http++
			if v.Key == "background" {
				t.Fatal("counted background request")
			}
		}
	}
	if http != 3 {
		t.Fatalf("late warm HTTP/duplicate offers changed: %d", http)
	}
	if len(current) >= len(old) {
		t.Fatal("fixture did not remove irrelevant warm completions")
	}
}

func TestPostWindowSelectionRetainsOldOnlyReusedEvidence(t *testing.T) {
	w := window{Start: at(10), End: at(20), StartSeq: 10, EndSeq: 20, DrainSeq: 25}
	for _, kind := range []string{kindSensor, kindEscalation} {
		t.Run(kind, func(t *testing.T) {
			o := []offer{{Kind: kind, Key: "reused-" + strconv.Itoa(len(kind)), At: at(12)}}
			c := completion{Kind: kind, Key: o[0].Key, Seq: 3, Observed: at(1), Done: at(2)}
			b := &bench{}
			if kind == kindSensor {
				b.sensor = []completion{c}
			} else {
				b.escalated = []completion{c}
			}
			got := account(o, b.completionsForWindow(o, &w), w)[kind]
			if got == nil || got.Reused != 1 || got.Missing != 0 {
				t.Fatal("stale identity became missing or disappeared", got)
			}
		})
	}
}

func TestPostWindowReaderRefusesRepeatedIdentityEvenOutsideWindow(t *testing.T) {
	w := window{Start: at(10), End: at(20)}
	for _, insideFirst := range []bool{false, true} {
		for _, selected := range []*window{nil, &w} {
			b := postWindowLedger(t, 3)
			f, err := os.OpenFile(b.ledgers[0], os.O_APPEND|os.O_WRONLY, 0600)
			if err != nil {
				t.Fatal(err)
			}
			observed := at(12)
			if insideFirst {
				observed = at(30)
			}
			if err := json.NewEncoder(f).Encode(ledgerLine{K: "seal", Q: 4, N: 1, O: observed.UnixNano()}); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if _, _, err := b.readLedgersForWindow(selected); err == nil {
				t.Fatal("repeated sensor identity silently changed the offered population")
			}
		}
	}
}

func TestPostWindowBoundaryDifferentialIncludesAckAndHTTPOutcomes(t *testing.T) {
	w := window{Start: at(10), End: at(20), StartSeq: 10, EndSeq: 20, DrainSeq: 25}
	all := []offer{
		{Kind: kindSensor, Key: "warm-late", At: at(1), Ack: at(11)},
		{Kind: kindSensor, Key: "at-start", At: at(10), Ack: at(11)},
		{Kind: kindSensor, Key: "at-end", At: at(20), Ack: at(21)},
		{Kind: kindSensor, Key: "stale", At: at(12), Ack: at(13)},
		{Kind: kindEscalation, Key: "probe-late", At: at(1)},
		{Kind: kindEscalation, Key: "probe-new", At: at(11)},
		{Kind: kindHTTP, Key: "late-http", At: at(1)},
		{Kind: kindHTTP, Key: "past-drain-final", At: at(11)},
		{Kind: kindHTTP, Key: "abandoned", At: at(12)},
		{Kind: kindHTTP, Key: "cached", At: at(13)},
		{Kind: kindHTTP, Key: "cached", At: at(14)},
	}
	selected := []offer{}
	for _, o := range all {
		if o.Kind == kindHTTP || !o.At.Before(w.Start) && o.At.Before(w.End) {
			selected = append(selected, o)
		}
	}
	b := &bench{
		sensor: []completion{
			{Kind: kindSensor, Key: "warm-late", Seq: 11, Observed: at(1), Done: at(11)},
			{Kind: kindSensor, Key: "at-start", Seq: 10, Observed: at(1), Done: at(2)},
			{Kind: kindSensor, Key: "at-start", Seq: 20, Observed: at(10), Done: at(11)},
			{Kind: kindSensor, Key: "at-start", Seq: 26, Observed: at(10), Done: at(21)},
			{Kind: kindSensor, Key: "at-end", Seq: 25, Observed: at(20), Done: at(21)},
			{Kind: kindSensor, Key: "stale", Seq: 3, Observed: at(1), Done: at(2)},
		},
		escalated: []completion{
			{Kind: kindEscalation, Key: "probe-late", Seq: 12, Observed: at(1), Done: at(11), VisibleAt: at(11)},
			{Kind: kindEscalation, Key: "probe-new", Seq: 21, Observed: at(11), Done: at(21), VisibleAt: at(21)},
		},
		httpEv: map[string]*httpEvidence{
			"late-http":        {Final: &completion{Key: "late-final", Seq: 15, Observed: at(1), Done: at(11)}},
			"past-drain-final": {Open: &completion{Key: "open", Seq: 16, Observed: at(11)}, Final: &completion{Key: "too-late", Seq: 26, Observed: at(11), Done: at(21)}},
			"abandoned":        {Abandoned: &completion{Key: "abandoned", Seq: 17, Observed: at(12), Done: at(13)}},
			"background":       {Final: &completion{Key: "background", Seq: 18, Observed: at(12), Done: at(13)}},
		},
		httpByReq: map[string]completion{"cached": {Kind: kindHTTP, Key: "cached", Seq: 19, Observed: at(13), Done: at(14)}},
		seenID:    map[string]int{"warm-late": 1, "at-start": 3, "at-end": 1, "stale": 1},
		acks:      &ackObserver{records: map[string]observedAck{"late-final": {At: at(11), Sequence: 15}}},
	}
	left, right := account(all, b.completions(all), w), account(selected, b.completionsForWindow(selected, &w), w)
	if !reflect.DeepEqual(left, right) {
		t.Fatalf("watermark/reuse accounting differs: old=%+v new=%+v", left, right)
	}
	if !reflect.DeepEqual(b.acknowledgmentStats(all, w), b.acknowledgmentStats(selected, w)) {
		t.Fatal("ack population/latency changed")
	}
	dir := t.TempDir()
	p, q := filepath.Join(dir, "all.jsonl"), filepath.Join(dir, "selected.jsonl")
	if err := b.writeAckPopulation(p, all, w); err != nil {
		t.Fatal(err)
	}
	if err := b.writeAckPopulation(q, selected, w); err != nil {
		t.Fatal(err)
	}
	l, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	r, err := os.ReadFile(q)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(l, r) {
		t.Fatalf("raw acknowledgment proof changed:\n%s\n%s", l, r)
	}
	a, au := classifyHTTP(all, b.httpEv, w, nil, nil, nil, 100)
	c, cu := classifyHTTP(selected, b.httpEv, w, nil, nil, nil, 100)
	if !reflect.DeepEqual(a, c) || !reflect.DeepEqual(au, cu) {
		t.Fatal("HTTP failed/open/abandoned/late outcomes changed")
	}
}
