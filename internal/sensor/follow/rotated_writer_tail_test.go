package follow

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Kubelet has renamed the open writer's inode and made a replacement.
// A resumed follower can encounter EOF on that plain rotated file while
// the old runtime writer still has bytes to append.
func TestResumedPlainRotationWaitsForOldWriter(t *testing.T) {
	dir, clock, opts := setup(t)
	opts.Grace = 2 * time.Second
	opts.WaitForRotatedWriter = true
	writer, err := os.OpenFile(opts.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	prefix := "2026-11-22T03:05:37.184Z stdout F "
	if _, err := writer.WriteString(prefix + "prior-visible\n"); err != nil {
		t.Fatal(err)
	}
	original, err := Open(opts, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	first, cp, err := original.Read(1)
	if err != nil || len(first) != 1 {
		t.Fatalf("prior committed prefix: %d, %v", len(first), err)
	}
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}

	rotated := filepath.Join(dir, "0.log.20261122-030537")
	if err := os.Rename(opts.Path, rotated); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(opts.Path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(opts, &cp, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	// The old writer is still open and the observed EOF is temporary.
	rows, _, err := reopened.Read(256)
	if err != nil || len(rows) != 0 {
		t.Fatalf("initial temporary EOF: %d, %v", len(rows), err)
	}
	earlyDrained := reopened.Drained()
	clock.Advance(500 * time.Millisecond)
	tail := strings.Repeat(prefix+strings.Repeat("x", 999)+"\n", 2513) + prefix + "e05c-last\n"
	if _, err := writer.WriteString(tail); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	got, payload := 0, 0
	expectedOffset := cp.Offset
	last := ""
	for pass := 0; pass < 20; pass++ {
		rows, _, err := reopened.Read(256)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row.Generation != first[0].Generation || row.Start != expectedOffset || !row.Last {
				t.Fatal("tail no longer follows the exact original generation offset")
			}
			expectedOffset = row.End
			last = strings.TrimPrefix(string(row.Data), prefix)
			payload += len(last)
			got++
		}
		clock.Advance(300 * time.Millisecond)
		if reopened.Drained() {
			break
		}
	}
	if earlyDrained || !reopened.Drained() || got != 2514 || payload != 2510496 || last != "e05c-last" || len(reopened.Gaps()) != 0 {
		t.Fatalf("early_drained=%v drained=%v tail_records=%d tail_payload_bytes=%d", earlyDrained, reopened.Drained(), got, payload)
	}
}
