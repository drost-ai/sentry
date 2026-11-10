package q01bench

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAckPopulationRetainsBoundaryTailMissingAndFailedOffers(t *testing.T) {
	b := &bench{sensor: []completion{{Key: "ok", Seq: 1, Observed: at(1)}, {Key: "failed", Seq: 2, Observed: at(2)}, {Key: "tail", Seq: 3, Observed: at(10.1)}}, seenID: map[string]int{"ok": 1, "failed": 1, "tail": 1}, httpEv: map[string]*httpEvidence{}, acks: &ackObserver{}}
	offers := []offer{{Kind: kindSensor, Key: "ok", At: at(1), Ack: at(1.2)}, {Kind: kindSensor, Key: "failed", At: at(2), Ack: at(2.3), Failed: true}, {Kind: kindHTTP, Key: "missing", At: at(3)}, {Kind: kindSensor, Key: "tail", At: at(10.1), Ack: at(10.2)}}
	path := filepath.Join(t.TempDir(), "acks.jsonl")
	if err := b.writeAckPopulation(path, offers, window{Start: at(0), End: at(11), DrainSeq: 100}); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	var rows []ackPopulationRow
	for scanner.Scan() {
		var row ackPopulationRow
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 || !rows[0].Matched || !rows[1].Failed || rows[2].Matched || rows[2].Error != "missing_final_record" {
		t.Fatal("population was filtered or invalid samples accepted", rows)
	}
	if !rows[3].Offered.Equal(t0.Add(10100 * time.Millisecond)) {
		t.Fatal("actual overrun tail was silently trimmed")
	}
	if err := b.writeAckPopulation(path, offers, window{Start: at(0), End: at(11)}); err == nil {
		t.Fatal("population evidence overwritten")
	}
}

func TestAckIdentityScopeContainsOnlyPublicIdentityMetadata(t *testing.T) {
	b := &bench{gcfg: genConfig{Installation: "local-test", Target: "demo-web", Tokens: []string{"private-credential"}, Outboxes: []generatorOutboxConfig{{Epoch: "first", KeyFile: "private-key"}, {Epoch: "second", KeyFile: "private-key2"}}}}
	path := filepath.Join(t.TempDir(), "identity.json")
	if err := b.writeAckIdentityScope(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if len(out) != 4 || out["sources"] == nil || strings.Contains(string(raw), "private-") {
		t.Fatal("identity export leaked configuration")
	}
	if err := b.writeAckIdentityScope(path); err == nil {
		t.Fatal("identity witness overwritten")
	}
}

func TestAckPopulationFirstUsableUsesConsumedMatchingStageReceipt(t *testing.T) {
	for _, badOpen := range []bool{false, true} {
		b := &bench{httpEv: map[string]*httpEvidence{"request": {Open: &completion{Key: "open", Seq: 1, Observed: at(1), Done: at(1.01)}, Final: &completion{Key: "final", Seq: 2, Observed: at(1), Done: at(1.02)}}}, acks: &ackObserver{records: map[string]observedAck{"open": {At: at(1.3), Sequence: 1}, "final": {At: at(1.5), Sequence: 2}}}}
		if badOpen {
			b.acks.records["open"] = observedAck{At: at(1.1), Sequence: 999}
		}
		p := filepath.Join(t.TempDir(), "acks.jsonl")
		if err := b.writeAckPopulation(p, []offer{{Kind: kindHTTP, Key: "request", At: at(1)}}, window{Start: at(0), End: at(2), DrainSeq: 2}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var row ackPopulationRow
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		want, seq := at(1.3), uint64(1)
		if badOpen {
			want, seq = at(1.5), 2
		}
		if !row.FirstUsableAt.Equal(want) || row.FirstUsableSequence != seq || !row.At.Equal(at(1.5)) {
			t.Fatal("first usable used a pre-commit stamp or mismatched receipt", row)
		}
	}
}

func TestAckPopulationSeparateWarmHTTPProofRetainsOriginalConsumedClock(t *testing.T) {
	b := &bench{httpEv: map[string]*httpEvidence{"warm": {Final: &completion{Key: "warm-final", Seq: 2, Observed: at(1), Completeness: "complete"}}, "high": {Final: &completion{Key: "high-final", Seq: 3, Observed: at(3)}}}, acks: &ackObserver{records: map[string]observedAck{"warm-final": {At: at(2.1), Sequence: 2}, "high-final": {At: at(3.1), Sequence: 3}}}}
	// Measured-window offer selection keeps every HTTP offer, even warm ones.
	offers := []offer{{Kind: kindHTTP, Key: "warm", At: at(1)}, {Kind: kindSensor, Key: "warm-tail-sensor", At: at(1.5)}, {Kind: kindEscalation, Key: "warm-tail-probe", At: at(1.6)}, {Kind: kindHTTP, Key: "high", At: at(3)}}
	path := filepath.Join(t.TempDir(), "warm-http.jsonl")
	if err := b.writeWarmHTTPAckPopulation(path, offers, at(2.5), 10); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var row ackPopulationRow
	if err := json.Unmarshal(raw, &row); err != nil {
		t.Fatal("warm proof should contain exactly one row", err)
	}
	if row.Key != "warm" || !row.Matched || !row.At.Equal(at(2.1)) || row.Sequence != 2 || row.FinalCompleteness != "complete" {
		t.Fatal("warm receipt omitted, rebound, or mixed with high phase", row)
	}
}

func TestWarmHTTPProofBoundaryDoesNotHideLateConsumedReceipt(t *testing.T) {
	for _, offered := range []time.Time{at(2), at(1.5)} {
		b := &bench{httpEv: map[string]*httpEvidence{"request": {Final: &completion{Key: "final", Seq: 1, Observed: offered, Completeness: "complete"}}}, acks: &ackObserver{records: map[string]observedAck{"final": {At: at(3), Sequence: 1}}}}
		path := filepath.Join(t.TempDir(), "warm.jsonl")
		if err := b.writeWarmHTTPAckPopulation(path, []offer{{Kind: kindHTTP, Key: "request", At: offered}}, at(2), 1); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if offered.Equal(at(2)) {
			if len(raw) != 0 {
				t.Fatal("handoff boundary offer included")
			}
			continue
		}
		var row ackPopulationRow
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal("late consumed receipt hidden", err)
		}
		if !row.At.Equal(at(3)) || !row.Matched {
			t.Fatal("late clock rebound or omitted", row)
		}
	}
}
