package retention_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/store"
)

type previewPause struct {
	armed           atomic.Bool
	once            sync.Once
	reached, resume chan struct{}
}

func (p *previewPause) pause(bucket string) {
	if bucket == "records" && p.armed.Load() {
		p.once.Do(func() { close(p.reached); <-p.resume })
	}
}

type previewBackend struct {
	catalog.Backend
	p *previewPause
}
type previewTx struct {
	catalog.Tx
	p *previewPause
}

func (t previewTx) Get(b string, k []byte) ([]byte, error) { t.p.pause(b); return t.Tx.Get(b, k) }
func (t previewTx) GetMany(b string, keys [][]byte) (map[string][]byte, error) {
	t.p.pause(b)
	if reader, ok := t.Tx.(catalog.BatchReader); ok {
		return reader.GetMany(b, keys)
	}
	out := map[string][]byte{}
	for _, k := range keys {
		v, err := t.Tx.Get(b, k)
		if err != nil {
			return nil, err
		}
		if v != nil {
			out[string(k)] = v
		}
	}
	return out, nil
}
func (b *previewBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	return b.Backend.Update(ctx, func(tx catalog.Tx) error { return fn(previewTx{tx, b.p}) })
}
func (b *previewBackend) View(ctx context.Context, fn func(catalog.Tx) error) error {
	return b.Backend.View(ctx, func(tx catalog.Tx) error { return fn(previewTx{tx, b.p}) })
}

func TestRetentionPreviewReleasesWriterAndRechecksWithdrawnGrant(t *testing.T) {
	e := newEnv(t)
	if e.dsn == "" {
		t.Skip("real PostgreSQL snapshot/write overlap")
	}
	e.commit("/preview", nil)
	e.advance(2 * time.Hour)
	pause := &previewPause{reached: make(chan struct{}), resume: make(chan struct{})}
	e.wrapCatalog = func(b catalog.Backend) catalog.Backend { return &previewBackend{b, pause} }
	e.reopen()
	var grantID string
	if err := e.st.View(func(tx *store.Tx) error {
		gs, err := auth.GrantsFor(tx, e.custody.PrincipalID)
		if len(gs) > 0 {
			grantID = gs[0].GrantID
		}
		return err
	}); err != nil || grantID == "" {
		t.Fatal("grant fixture", err)
	}
	var once sync.Once
	release := func() { once.Do(func() { close(pause.resume) }) }
	defer release()
	pause.armed.Store(true)
	result := make(chan error, 1)
	go func() {
		_, err := e.ret.Plan(e.custody, contract.RetentionPlanRequest{Policy: e.spec(time.Hour, 3*time.Hour)})
		result <- err
	}()
	select {
	case <-pause.reached:
	case <-time.After(5 * time.Second):
		t.Fatal("preview did not reach records")
	}
	write := make(chan error, 1)
	go func() {
		_, err := auth.New(e.st).RevokeGrant(e.admin, grantID, "withdraw during preview", nil)
		write <- err
	}()
	select {
	case err := <-write:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		release()
		<-result
		<-write
		t.Fatal("a read-only preview held the writer and blocked grant revocation")
	}
	release()
	if err := <-result; err == nil {
		t.Fatal("preview was persisted after its grant was withdrawn")
	}
	count := 0
	if err := e.st.View(func(tx *store.Tx) error {
		return tx.ForEach("retention_plans", "", "", func(string, []byte) error { count++; return nil })
	}); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("unauthorized plans persisted: %d", count)
	}
}

func TestRetentionPreviewBatchesFactsWithoutChangingImpact(t *testing.T) {
	e := newEnv(t)
	if e.dsn == "" {
		t.Skip("PostgreSQL read budget")
	}
	for range 600 {
		e.commit("/preview-batch", nil)
	}
	e.advance(2 * time.Hour)
	before := e.st.BackendReads()
	plan, err := e.ret.Plan(e.custody, contract.RetentionPlanRequest{Policy: e.spec(time.Hour, 3*time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	reads := e.st.BackendReads() - before
	if plan.Impact.Scanned != 600 || plan.Impact.ArchivePending != 600 || plan.Impact.RawEligible != 0 || plan.Impact.Truncated {
		t.Fatalf("incorrect impact: %+v", plan.Impact)
	}
	t.Logf("preview backend reads: %d for600 records", reads)
	if reads > 100 {
		t.Fatalf("preview still reads facts per record: %d", reads)
	}
}
