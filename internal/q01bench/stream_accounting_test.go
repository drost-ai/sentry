package q01bench

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/testenv"
)

func TestLongMetadataWindowRequiresStreamingAccounting(t *testing.T) {
	t.Setenv("SENTRY_Q01_METADATA", "1")
	t.Setenv("SENTRY_Q01_SECONDS", "1800")
	t.Setenv("SENTRY_Q01_STREAM_ACCOUNTING", "0")
	if _, err := loadConfig(); err == nil {
		t.Fatal("long post-only window accepted")
	}
	t.Setenv("SENTRY_Q01_STREAM_ACCOUNTING", "1")
	if cfg, err := loadConfig(); err != nil || !cfg.StreamAccounting || cfg.Phases.Measure != 30*time.Minute {
		t.Fatalf("streaming window: %+v %v", cfg, err)
	}
	t.Setenv("SENTRY_Q01_POST_READ", "3600")
	if _, err := loadConfig(); err == nil {
		t.Fatal("post bound exceeded journal horizon")
	}
}

func TestStreamingAccountingSurvivesJournalPruningAndRefusesRestore(t *testing.T) {
	var clock atomic.Int64
	clock.Store(time.Now().UTC().UnixNano())
	env := testenv.Start(t, testenv.Options{PlatformClock: func() time.Time { return time.Unix(0, clock.Load()).UTC() }, Metadata: &retention.MetadataConfig{Journal: store.JournalLimits{RetainSeconds: 30}}})
	mk := func() *bench {
		return &bench{t: t, env: env, cfg: config{StreamAccounting: true}, obsByID: map[string]completion{}, httpByReq: map[string]completion{}, seenID: map[string]int{}}
	}
	b := mk()
	if err := b.streamAccounting(); err != nil {
		t.Fatal(err)
	}
	for cycle := 0; cycle < 3; cycle++ {
		resp, err := http.Post(env.GatewayURL()+"/api/exchange?marker=stream-accounting", "application/octet-stream", bytes.NewReader([]byte("body")))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		request := resp.Header.Get("Sentry-Request-Id")
		env.WaitFor("recorded final transaction", 10*time.Second, func() bool {
			if err := b.streamAccounting(); err != nil {
				t.Fatal(err)
			}
			e := b.httpEv[request]
			return e != nil && e.Final != nil
		})
		through := b.scanned
		clock.Add(int64(time.Minute))
		env.WaitFor("journal pruned through collected history", 10*time.Second, func() bool {
			if _, err := env.Platform.Metadata.Step(); err != nil {
				t.Fatal(err)
			}
			st, err := env.Store().JournalState()
			if err != nil {
				t.Fatal(err)
			}
			return st.Floor >= through
		})
		if err := b.streamAccounting(); err != nil {
			t.Fatalf("collected history was lost at cycle %d: %v", cycle, err)
		}
	}
	if len(b.httpEv) != 3 {
		t.Fatalf("request accounting %d", len(b.httpEv))
	}
	b.seen.each(func(id string, n int) {
		if n != 1 {
			t.Fatalf("duplicate %s: %d", id, n)
		}
	})
	late := mk()
	if err := late.streamAccounting(); !errors.Is(err, store.ErrCursorExpired) {
		t.Fatalf("late observer silently skipped history: %v", err)
	}
	if err := env.Store().Update(func(tx *store.Tx) error {
		_, err := tx.BeginRestoreGeneration(store.RestorePoint{RestoreID: "rs_accounting_restore"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.streamAccounting(); err == nil || !strings.Contains(err.Error(), "incarnation changed") {
		t.Fatalf("observer crossed a restore: %v", err)
	}
}

func TestDatasetBudgetIsExplicitAndBounded(t *testing.T) {
	t.Setenv("SENTRY_Q01_DATASET_GIB", "")
	cfg, err := loadConfig()
	if err != nil || cfg.DatasetGiB != 3 {
		t.Fatalf("diagnostic default: %+v %v", cfg, err)
	}
	t.Setenv("SENTRY_Q01_DATASET_GIB", "12")
	cfg, err = loadConfig()
	if err != nil || cfg.DatasetGiB != 12 {
		t.Fatalf("declared reference budget: %+v %v", cfg, err)
	}
	for _, bad := range []string{"0", "-1", "17", "999999999999999999999"} {
		t.Setenv("SENTRY_Q01_DATASET_GIB", bad)
		if _, err := loadConfig(); err == nil {
			t.Fatalf("accepted budget %s", bad)
		}
	}
}
