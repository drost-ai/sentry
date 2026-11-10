package q01bench

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/producer"
)

func TestDeliveryTracePopulationAndStageBoundaries(t *testing.T) {
	now := time.Now().UTC()
	valid := producer.Trace{Sequence: 1, Kind: contract.KindHTTPTransaction, Stage: contract.StageFinal, ObservedAt: now, CompletedAt: now.Add(time.Millisecond), SealedAt: now.Add(3 * time.Millisecond), PickedAt: now.Add(6 * time.Millisecond), DeliveredAt: now.Add(16 * time.Millisecond), CommitMS: 4, Batch: 7}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.Encode(valid)
	open := valid
	open.Stage = contract.StageOpen
	enc.Encode(open)
	before := valid
	before.ObservedAt = now.Add(-time.Second)
	enc.Encode(before)
	after := valid
	after.ObservedAt = now.Add(time.Second)
	enc.Encode(after)
	bad := valid
	bad.Sequence = 2
	bad.PickedAt = bad.SealedAt.Add(-time.Second)
	enc.Encode(bad)
	buf.WriteString("{\"unfinished\":")
	res, err := summarizeDeliveryTrace(&buf, window{Start: now, End: now.Add(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	if res["window_finals"] != 2 || res["unique_sequences"] != 2 || res["invalid_order_or_timing"] != 1 || res["trailing_incomplete_line"] != true {
		t.Fatalf("population: %+v", res)
	}
	stats := res["stages"].(map[string]any)
	for key, want := range map[string]float64{"capture_ms": 1, "seal_ms": 2, "sealed_to_pick_ms": 3, "picked_to_delivered_ms": 10, "batch_rpc_ms": 4, "picked_residual_ms": 6, "observed_to_delivered_ms": 16, "batch_records_record_weighted": 7} {
		if got := stats[key].(map[string]float64)["p95"]; got != want {
			t.Fatalf("%s got %v want %v", key, got, want)
		}
	}
	if _, err := summarizeDeliveryTrace(bytes.NewBufferString("{}broken\n"), window{}); err == nil {
		t.Fatal("malformed completed line accepted")
	}
}

func TestDeliveryTraceSnapshotExclusiveAndPrivate(t *testing.T) {
	dir := t.TempDir()
	source, dest := filepath.Join(dir, "source"), filepath.Join(dir, "snapshot")
	if err := os.WriteFile(source, []byte("{}\npartial"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := snapshotDeliveryTrace(source, dest, window{})
	if err != nil {
		t.Fatal(err)
	}
	if res["snapshot_bytes"] != int64(10) || res["trailing_incomplete_line"] != true || res["source_trailing_incomplete_line"] != true {
		t.Fatalf("snapshot %+v", res)
	}
	st, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("permissions %v", st.Mode())
	}
	if _, err := snapshotDeliveryTrace(source, dest, window{}); err == nil {
		t.Fatal("overwrote prior diagnostic")
	}
}

func TestDeliveryTraceConfigExplicit(t *testing.T) {
	t.Setenv("SENTRY_Q01_DELIVERY_TRACE", "invalid")
	if _, err := loadConfig(); err == nil {
		t.Fatal("invalid flag accepted")
	}
	t.Setenv("SENTRY_Q01_DELIVERY_TRACE", "1")
	c, err := loadConfig()
	if err != nil || !c.DeliveryTrace {
		t.Fatalf("config %+v %v", c, err)
	}
}

func TestAgedDeliveryTraceStreamsWholePrefixAndKeepsEveryWindowContext(t *testing.T) {
	now := time.Now().UTC()
	w := window{Start: now, End: now.Add(time.Second)}
	line := func(seq uint64, observed, delivered time.Time) []byte {
		raw, err := json.Marshal(producer.Trace{Sequence: seq, Kind: contract.KindHTTPTransaction, Stage: contract.StageFinal, ObservedAt: observed, CompletedAt: observed, SealedAt: observed, PickedAt: observed, DeliveredAt: delivered})
		if err != nil {
			t.Fatal(err)
		}
		return append(raw, '\n')
	}
	var raw, expected bytes.Buffer
	for n := range 12 {
		raw.Write(line(uint64(n+1), now.Add(-time.Minute), now.Add(-time.Second)))
	}
	// A final in-window record, its duplicate, and an old capture delivered
	// during measurement must all survive. Tail bytes remain in the raw source.
	for _, record := range [][]byte{line(100, now, now.Add(time.Millisecond)), line(100, now, now.Add(time.Millisecond)), line(101, now.Add(-time.Minute), now.Add(time.Millisecond))} {
		raw.Write(record)
		expected.Write(record)
	}
	raw.WriteString("{\"partial\":")
	dir := t.TempDir()
	source, dest := filepath.Join(dir, "source"), filepath.Join(dir, "dest")
	if err := os.WriteFile(source, raw.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	res, err := snapshotDeliveryTraceBounded(source, dest, w, int64(raw.Len()), int64(expected.Len()))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, expected.Bytes()) || res["window_context_filtered"] != true || res["source_lines_scanned_for_filter"] != 15 || res["source_lines_outside_context"] != 12 || res["source_trailing_incomplete_line"] != true || res["duplicate_sequences"] != 1 || res["window_finals"] != 2 {
		t.Fatalf("lossy window context or lost duplicate: %+v", res)
	}
	if res["source_prefix_sha256"] != fmt.Sprintf("%x", sha256.Sum256(raw.Bytes())) {
		t.Fatal("source prefix digest omits bytes")
	}
	if after, err := os.ReadFile(source); err != nil || !bytes.Equal(after, raw.Bytes()) {
		t.Fatal("raw source changed", err)
	}
	if _, err := snapshotDeliveryTraceBounded(source, filepath.Join(dir, "source-bound"), w, int64(raw.Len()-1), int64(expected.Len())); err == nil {
		t.Fatal("source scan bound ignored")
	}
	if _, err := snapshotDeliveryTraceBounded(source, filepath.Join(dir, "export-bound"), w, int64(raw.Len()), int64(expected.Len()-1)); err == nil {
		t.Fatal("measured export bound ignored")
	}
	if err := os.WriteFile(source, append(raw.Bytes()[:raw.Len()-len("{\"partial\":")], []byte("broken-old-entry\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotDeliveryTraceBounded(source, filepath.Join(dir, "malformed"), w, int64(raw.Len()+100), int64(expected.Len())); err == nil {
		t.Fatal("malformed non-window entry silently omitted")
	}
}
