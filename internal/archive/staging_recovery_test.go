package archive_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

func TestNativeTerminalStagingCleanupRemainsRecoverable(t *testing.T) {
	for _, mode := range []string{"cleanup-failure", "old-terminal-orphan"} {
		t.Run(mode, func(t *testing.T) {
			var traces []archive.SegmentTrace
			e := mixedCostEnv(t, &traces)
			nativeReviewEnable(t, e, e.ar.Config().Class)
			ids := nativeReviewAdmit(t, e, "demo-web", 0, 1, 3)
			var path, saved string
			if mode == "cleanup-failure" {
				e.ar.Faults = &archive.Faults{BeforeCommit: func() error {
					if path != "" {
						return nil
					}
					c := e.custody(ids[0])
					path = filepath.Join(e.ar.Config().StagingDir, c.SegmentID+".dsa")
					saved = path + ".saved"
					if err := os.Rename(path, saved); err != nil {
						return err
					}
					if err := os.Mkdir(path, 0700); err != nil {
						return err
					}
					return os.WriteFile(filepath.Join(path, "occupied"), []byte("forced non-empty cleanup obstacle"), 0600)
				}}
			}
			e.advance(31 * time.Second)
			lease := e.lease("terminal-staging-review")
			var stepErr error
			for range 3 {
				stepErr = e.ar.Step(ctx, lease)
				if stepErr != nil {
					break
				}
			}
			c := e.custody(ids[0])
			if c == nil || c.State != contract.ArchiveCommitted {
				t.Fatal("fixture did not commit actual native custody", c, stepErr)
			}
			if mode == "cleanup-failure" {
				if stepErr == nil {
					t.Fatal("terminal cleanup failure was hidden and lost its durable retry")
				}
				if err := e.st.View(func(tx *store.Tx) error {
					item, err := work.Get(tx, archive.QueueSegments, c.SegmentID)
					if err == nil && item == nil {
						t.Fatal("terminal local-file cleanup lost durable work")
					}
					return err
				}); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(path, "occupied")); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(saved, path); err != nil {
					t.Fatal(err)
				}
			} else {
				if stepErr != nil {
					t.Fatal(stepErr)
				}
				// Recreate the exact already-published ciphertext left by an old
				// crash after DB commit but before its best-effort unlink callback.
				seg := e.segment(c.SegmentID)
				body, err := e.reader.GetRange(ctx, seg.ObjectKey, seg.VersionID, 0, seg.Size)
				if err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(e.ar.Config().StagingDir, seg.ID+".dsa")
				f, err := os.Create(path)
				if err != nil {
					t.Fatal(err)
				}
				_, copyErr := f.ReadFrom(body)
				if err := errors.Join(copyErr, body.Close(), f.Close()); err != nil {
					t.Fatal(err)
				}
			}
			unknown := filepath.Join(e.ar.Config().StagingDir, contract.NewID("sg")+".dsa")
			if err := os.WriteFile(unknown, []byte("unknown fixture file must remain"), 0600); err != nil {
				t.Fatal(err)
			}
			e.reopen()
			e.advance(time.Minute)
			lease = e.lease("terminal-staging-review")
			if err := e.ar.Step(ctx, lease); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("terminal staging file survived actual restart recovery", err)
			}
			if got, err := os.ReadFile(unknown); err != nil || string(got) != "unknown fixture file must remain" {
				t.Fatal("recovery touched an unowned staging file", err)
			}
			if err := e.st.View(func(tx *store.Tx) error {
				item, err := work.Get(tx, archive.QueueSegments, c.SegmentID)
				if err == nil && item != nil {
					t.Fatal("successful terminal cleanup retained work", item)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			for _, id := range ids {
				if c := e.custody(id); c.State != contract.ArchiveCommitted || c.Revision() != 2 {
					t.Fatal("local scratch cleanup changed committed custody", c)
				}
			}
		})
	}
}
