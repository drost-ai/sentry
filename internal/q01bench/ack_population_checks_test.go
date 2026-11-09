package q01bench

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAckPopulationRetainsBoundaryTailMissingAndFailedOffers(t *testing.T) {
	b := &bench{seenID: map[string]int{"ok": 1, "failed": 1, "tail": 1}, httpEv: map[string]*httpEvidence{}, acks: &ackObserver{}}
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
