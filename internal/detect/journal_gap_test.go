package detect_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/detect"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
)

// TestDetectorRecordsTheRangeItSkipped: a detector whose checkpoint fell
// below the journal floor (it was not a protected consumer while the floor
// rose) resumes at the floor and records the skipped range durably;
// registered as a protected consumer, it never falls below
// (docs/metadata-lifecycle.md section 3).
func TestDetectorRecordsTheRangeItSkipped(t *testing.T) {
	for _, protected := range []bool{false, true} {
		t.Run(fmt.Sprintf("protected=%v", protected), func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "state")
			os.Mkdir(dir, 0o700)
			keyFile := filepath.Join(root, "k")
			if _, err := seal.GenerateKeyFile(keyFile, "test"); err != nil {
				t.Fatal(err)
			}
			opts := store.Options{Dir: dir, KeyFile: keyFile, Installation: "local-test", JournalRetention: 3}
			if protected {
				opts.ProtectedConsumers = []string{detect.CheckpointName}
			}
			st, err := store.Open(opts)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			for i := 0; i < 10; i++ {
				if err := st.Update(func(tx *store.Tx) error {
					_, err := tx.AppendEvent(contract.Event{Type: contract.EventCoverageChanged, Target: "demo-web", Subject: contract.Subject{Kind: "coverage", ID: fmt.Sprint(i)}})
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := detect.New(st, nil).ProcessAvailable(); err != nil {
				t.Fatal(err)
			}
			var gap *store.ConsumerGap
			var checkpoint uint64
			st.View(func(tx *store.Tx) error {
				checkpoint = tx.Checkpoint(detect.CheckpointName)
				gap, err = tx.LastConsumerGap(detect.CheckpointName)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case protected && (gap != nil || checkpoint != 10):
				t.Fatalf("a protected detector skipped events: checkpoint %d, gap %+v", checkpoint, gap)
			case !protected && (gap == nil || gap.From != 0 || gap.To != 7 || checkpoint != 7):
				t.Fatalf("an unprotected detector below the floor must record what it skipped: checkpoint %d, gap %+v", checkpoint, gap)
			}
		})
	}
}
