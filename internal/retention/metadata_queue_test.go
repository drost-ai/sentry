package retention_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/assessments"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/retention"
)

type delayedAdmission struct {
	catalog.Backend
	enabled *atomic.Bool
}

func (b delayedAdmission) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	if b.enabled.Load() {
		time.Sleep(150 * time.Millisecond)
	}
	return b.Backend.Update(ctx, fn)
}

func TestMetadataQueueWaitDoesNotShrinkCheapTransactions(t *testing.T) {
	e := newEnv(t)
	if e.dsn == "" {
		t.Skip("PostgreSQL admission timing")
	}
	var enabled atomic.Bool
	e.wrapCatalog = func(b catalog.Backend) catalog.Backend { return delayedAdmission{b, &enabled} }
	e.reopen()
	cfg := retention.MetadataConfig{}
	cfg.Outcomes.LookupSeconds = 60
	m, err := retention.NewMetadata(e.st, cfg, []retention.ReferenceIndexer{{Name: "actions", Bucket: "actions", Index: action.IndexMetadataReferences}, {Name: "assessments", Bucket: assessments.Bucket, Index: assessments.IndexMetadataReferences}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	enabled.Store(true)
	if _, err := m.Step(); err != nil {
		t.Fatal(err)
	}
	stats := m.Scheduling()
	t.Logf("metadata hold=%s elapsed=%s batch=%d -> %d", stats.Hold, stats.Elapsed, stats.PreviousBatch, stats.NextBatch)
	if stats.Elapsed-stats.Hold < 100*time.Millisecond {
		t.Fatal("admission delay was not exercised")
	}
	if stats.Hold <= 50*time.Millisecond && !stats.ProductiveBacklog && stats.NextDelay > 100*time.Millisecond {
		t.Fatal("admission wait charged as writer time for pacing")
	}
	if stats.Hold <= 50*time.Millisecond && stats.NextBatch < stats.PreviousBatch {
		t.Fatal("queue wait shrank a transaction that stayed within its writer budget")
	}
}
