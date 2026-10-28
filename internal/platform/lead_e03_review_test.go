package platform_test

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/platform"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestLeadE03RepeatedRestoreInvalidatesOtherBranchCursor(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Archive: "none", Catalog: "bbolt"})
	world(t, env)
	var m contract.BackupManifest
	if err := env.AdminClient().Do(context.Background(), "POST", "/v1/admin/backups", contract.BackupRequest{Reason: "synthetic recovery test"}, &m); err != nil {
		t.Fatal(err)
	}
	env.StopPlatform()
	restore := func(n int) {
		path := writeConfig(t, env, fmt.Sprintf("lead-restored-%d.json", n), func(c *platform.Config) {
			c.StateDir = filepath.Join(env.Dir, fmt.Sprintf("lead-restored-state-%d", n))
		})
		rep, err := platform.Restore(context.Background(), m.Directory, path)
		if err != nil {
			t.Fatalf("restore %d: %+v %v", n, rep, err)
		}
		cfg, err := platform.LoadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		env.PlatformCfg = cfg
		env.StartPlatform()
	}
	restore(1)
	get(t, env, "/api/search?q=first-recovery")
	env.WaitFor("first recovery evidence", 10*time.Second, func() bool {
		for _, ev := range env.Events(contract.EventObservationRecorded) {
			var o map[string]any
			json.Unmarshal(ev.Data, &o)
			_ = o
			if ev.RecordedAt.After(m.SnapshotAt) {
				return true
			}
		}
		return false
	})
	cursor := drain(t, env)
	firstGeneration := env.Platform.Store.RestoreGeneration()
	firstLineage := env.Platform.Store.RestoreLineage()
	env.StopPlatform()
	restore(2)
	// Let new, different events occupy the discarded branch's positions.
	old, err := contract.DecodeCursor(env.Platform.Store.Installation(), firstLineage, cursor)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		get(t, env, fmt.Sprintf("/api/search?q=second-recovery-%d", i))
	}
	env.WaitFor("second recovery journal", 10*time.Second, func() bool {
		var head uint64
		env.Platform.Store.View(func(tx *store.Tx) error { head, _ = tx.Head(); return nil })
		return head >= old.Sequence
	})
	// The API must reject a cursor from a discarded recovery branch.
	_, r := events(t, env, cursor)
	if r.code() != contract.ErrCursorExpired {
		t.Fatalf("discarded-branch cursor accepted: first generation=%d second=%d status=%d code=%s", firstGeneration, env.Platform.Store.RestoreGeneration(), r.status, r.code())
	}
}
