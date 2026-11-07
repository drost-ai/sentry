package q01bench

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/gateway/producer"
)

// Snapshot a bounded prefix after drain. The producer may still append to the
// source; only newline-terminated entries inside the sampled length are read.
// This is opt-in diagnostic IO and does not replace the independent receipt
// and per-request accounting. The file contains IDs, times and sizes, no bodies.
func snapshotDeliveryTrace(source, dest string, w window) (map[string]any, error) {
	f, err := os.Open(source)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() > 256<<20 {
		return nil, fmt.Errorf("delivery trace exceeds 256 MiB diagnostic bound")
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	_, copyErr := io.CopyN(out, f, st.Size())
	closeErr := out.Close()
	if copyErr != nil {
		return nil, copyErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	snapshot, err := os.Open(dest)
	if err != nil {
		return nil, err
	}
	defer snapshot.Close()
	res, err := summarizeDeliveryTrace(snapshot, w)
	if res != nil {
		res["snapshot_bytes"] = st.Size()
	}
	return res, err
}

func summarizeDeliveryTrace(r io.Reader, w window) (map[string]any, error) {
	reader := bufio.NewReaderSize(r, 64<<10)
	values := map[string][]float64{}
	seen := map[uint64]bool{}
	lines, finals, duplicate, invalid, trailing := 0, 0, 0, 0, false
	for {
		line, err := reader.ReadSlice('\n')
		if err == io.EOF {
			trailing = len(line) > 0
			break
		}
		if err != nil {
			return nil, fmt.Errorf("delivery trace line %d: %w", lines+1, err)
		}
		lines++
		var tr producer.Trace
		if err := json.Unmarshal(line, &tr); err != nil {
			return nil, fmt.Errorf("delivery trace line %d: %w", lines, err)
		}
		if tr.Kind != contract.KindHTTPTransaction || tr.Stage != "" && tr.Stage != contract.StageFinal || tr.ObservedAt.Before(w.Start) || !tr.ObservedAt.Before(w.End) {
			continue
		}
		finals++
		if seen[tr.Sequence] {
			duplicate++
		}
		seen[tr.Sequence] = true
		if tr.Sequence == 0 || tr.ObservedAt.IsZero() || tr.CompletedAt.Before(tr.ObservedAt) || tr.SealedAt.Before(tr.CompletedAt) || tr.PickedAt.Before(tr.SealedAt) || tr.DeliveredAt.Before(tr.PickedAt) || math.IsNaN(tr.CommitMS) || math.IsInf(tr.CommitMS, 0) || tr.CommitMS < 0 {
			invalid++
			continue
		}
		ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
		for key, v := range map[string]float64{
			"capture_ms":                    ms(tr.CompletedAt.Sub(tr.ObservedAt)),
			"seal_ms":                       ms(tr.SealedAt.Sub(tr.CompletedAt)),
			"sealed_to_pick_ms":             ms(tr.PickedAt.Sub(tr.SealedAt)),
			"picked_to_delivered_ms":        ms(tr.DeliveredAt.Sub(tr.PickedAt)),
			"batch_rpc_ms":                  tr.CommitMS,
			"picked_residual_ms":            math.Max(0, ms(tr.DeliveredAt.Sub(tr.PickedAt))-tr.CommitMS),
			"observed_to_delivered_ms":      ms(tr.DeliveredAt.Sub(tr.ObservedAt)),
			"batch_records_record_weighted": float64(tr.Batch),
		} {
			values[key] = append(values[key], v)
		}
	}
	stats := map[string]any{}
	for key, v := range values {
		stats[key] = percentiles(v)
	}
	return map[string]any{"lines": lines, "window_finals": finals, "unique_sequences": len(seen), "duplicate_sequences": duplicate, "invalid_order_or_timing": invalid, "trailing_incomplete_line": trailing, "stages": stats, "scope": "diagnostic final HTTP records observed in [T0,T1); record-weighted percentiles; residual includes coordinator and retry waiting, not an exact queue timer; receipt observer remains authoritative; percentile components are not additive"}, nil
}
