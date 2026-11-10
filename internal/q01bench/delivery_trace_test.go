package q01bench

import (
	"bufio"
	"crypto/sha256"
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
	return snapshotDeliveryTraceBounded(source, dest, w, 1<<30, 256<<20)
}

// A full aged warmup can exceed the export bound even though the measured
// window does not. Scan the complete fixed source prefix with bounded memory,
// retaining all entries observed in the measurement or delivered after T0
// (including old captures arriving late). The original trace remains in the
// preserved fixture state. Small traces retain their byte-identical prefix.
func snapshotDeliveryTraceBounded(source, dest string, w window, sourceBound, exportBound int64) (map[string]any, error) {
	f, err := os.Open(source)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() > sourceBound {
		return nil, fmt.Errorf("delivery trace source exceeds %d byte streaming bound", sourceBound)
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	digest := sha256.New()
	prefix := io.TeeReader(io.NewSectionReader(f, 0, st.Size()), digest)
	var copied int64
	var copyErr error
	filtered, scanned, omitted, trailing := st.Size() > exportBound, 0, 0, false
	if !filtered {
		copied, copyErr = io.CopyN(out, prefix, st.Size())
	} else {
		reader := bufio.NewReaderSize(prefix, 64<<10)
		var readBytes int64
		for {
			line, readErr := reader.ReadSlice('\n')
			readBytes += int64(len(line))
			if readErr == io.EOF {
				trailing = len(line) > 0
				if readBytes != st.Size() {
					copyErr = fmt.Errorf("delivery trace source changed length inside fixed prefix")
				}
				break
			}
			if readErr != nil {
				copyErr = fmt.Errorf("delivery trace source line%d: %w", scanned+1, readErr)
				break
			}
			scanned++
			var tr producer.Trace
			if err := json.Unmarshal(line, &tr); err != nil {
				copyErr = fmt.Errorf("delivery trace source line%d: %w", scanned, err)
				break
			}
			relevant := !tr.ObservedAt.Before(w.Start) && tr.ObservedAt.Before(w.End) || !tr.DeliveredAt.Before(w.Start)
			if !relevant {
				omitted++
				continue
			}
			if copied+int64(len(line)) > exportBound {
				copyErr = fmt.Errorf("delivery trace measured context exceeds %d byte export bound", exportBound)
				break
			}
			var n int
			n, copyErr = out.Write(line)
			copied += int64(n)
			if copyErr != nil {
				break
			}
		}
	}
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
		if !filtered {
			trailing, _ = res["trailing_incomplete_line"].(bool)
		}
		res["snapshot_bytes"] = copied
		res["source_prefix_bytes"] = st.Size()
		res["source_prefix_sha256"] = fmt.Sprintf("%x", digest.Sum(nil))
		res["source_prefix_bound_bytes"] = sourceBound
		res["snapshot_bound_bytes"] = exportBound
		res["window_context_filtered"] = filtered
		res["source_lines_scanned_for_filter"] = scanned
		res["source_lines_outside_context"] = omitted
		res["source_trailing_incomplete_line"] = trailing
		res["snapshot_scope"] = "fixed complete prefix when within export bound; otherwise complete parse of fixed prefix retaining every entry observed in[T0,T1) OR delivered at/afterT0; original raw trace retained in preserved fixture state"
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
