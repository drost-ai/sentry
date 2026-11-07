package store

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
)

type admissionLaneSpy struct {
	catalog.Backend
	last atomic.Int32
}

func (b *admissionLaneSpy) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	b.last.Store(int32(catalog.LaneOf(ctx)))
	return b.Backend.Update(ctx, fn)
}

func TestGroupedSingleWriterPreservesIngestAdmissionHint(t *testing.T) {
	t.Setenv("SENTRY_TEST_CATALOG", "bbolt")
	e := newEnv(t)
	raw, err := boltcat.Open(filepath.Join(e.dir, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	spy := &admissionLaneSpy{Backend: raw}
	st, err := Open(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, Catalog: spy})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpdateGroupedLane(catalog.LaneIngest, func(tx *Tx) error { return tx.PutRaw("test", "ingest", nil) }); err != nil {
		t.Fatal(err)
	}
	if got := catalog.WriteLane(spy.last.Load()); got != catalog.LaneIngest {
		t.Fatal("single-writer grouping discarded requested admission", got)
	}
	if err := st.UpdateGrouped(func(tx *Tx) error { return tx.PutRaw("test", "ordinary", nil) }); err != nil {
		t.Fatal(err)
	}
	if got := catalog.WriteLane(spy.last.Load()); got != catalog.LaneControl {
		t.Fatal("ingest hint leaked into later ordinary work", got)
	}
}
