package features

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
)

// The wrapper measures backend requests without timing assertions. Both
// catalogs exercise the same atomic registration, replay and rollback rules.
type handleBackend struct {
	catalog.Backend
	points, batches int
	maxBatch        int
	failBatch       bool
}
type handleTx struct {
	catalog.Tx
	backend *handleBackend
}

var errHandleRead = errors.New("injected handle batch read failure")

func (b *handleBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	return b.Backend.Update(ctx, func(tx catalog.Tx) error { return fn(&handleTx{tx, b}) })
}
func (b *handleBackend) View(ctx context.Context, fn func(catalog.Tx) error) error {
	return b.Backend.View(ctx, func(tx catalog.Tx) error { return fn(&handleTx{tx, b}) })
}
func (t *handleTx) Get(bucket string, key []byte) ([]byte, error) {
	if bucket == bucketHandles {
		t.backend.points++
	}
	return t.Tx.Get(bucket, key)
}
func (t *handleTx) Buckets() ([]string, error) { return catalog.ListBuckets(t.Tx) }
func (t *handleTx) GetMany(bucket string, keys [][]byte) (map[string][]byte, error) {
	if bucket == bucketHandles {
		t.backend.batches++
		if len(keys) > t.backend.maxBatch {
			t.backend.maxBatch = len(keys)
		}
		if t.backend.failBatch {
			return nil, errHandleRead
		}
	}
	if b, ok := t.Tx.(catalog.BatchReader); ok {
		return b.GetMany(bucket, keys)
	}
	out := map[string][]byte{}
	for _, key := range keys {
		value, err := t.Tx.Get(bucket, key)
		if err != nil {
			return nil, err
		}
		out[string(key)] = value
	}
	return out, nil
}

func handleStore(t *testing.T) (*store.Store, *handleBackend) {
	t.Helper()
	root := t.TempDir()
	key := filepath.Join(root, "key")
	if _, err := seal.GenerateKeyFile(key, "test"); err != nil {
		t.Fatal(err)
	}
	var backend catalog.Backend
	var err error
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
		db := pgtest.Shared(t).NewDatabase(t)
		const schema = "sentry_handles"
		if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: schema, RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
		backend, err = pgcat.Open(context.Background(), pgcat.Options{DSN: db.RuntimeDSN, Schema: schema, AllowInsecureLocal: true})
	} else {
		backend, err = boltcat.Open(filepath.Join(root, "catalog.db"))
	}
	if err != nil {
		t.Fatal(err)
	}
	b := &handleBackend{Backend: backend}
	st, err := store.Open(store.Options{Dir: filepath.Join(root, "state"), Catalog: b, KeyFile: key, Installation: "handle-test"})
	if err != nil {
		backend.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st, b
}

func handleRecord(path string) *contract.ProducerRecord {
	query := url.Values{}
	headers := map[string][]string{}
	for i := 0; i < 64; i++ {
		query.Set(fmt.Sprintf("q%d", i), fmt.Sprintf("query-private-%d", i))
		headers[fmt.Sprintf("X-Field-%d", i)] = []string{fmt.Sprintf("header-private-%d", i)}
	}
	return &contract.ProducerRecord{Identity: contract.EvidenceIdentity{Target: "demo-web"}, HTTP: &contract.HTTPTransaction{
		Request:  contract.HTTPRequest{Method: "GET", RequestURI: path + "?" + query.Encode(), Headers: headers},
		Response: contract.HTTPResponse{Status: 200, Origin: contract.OriginUpstream},
	}}
}

func TestProjectionRegistersHandlesInOneRead(t *testing.T) {
	st, b := handleStore(t)
	rec := handleRecord("/bounded")
	var first contract.RequestFeatures
	b.points, b.batches = 0, 0
	if err := st.Update(func(tx *store.Tx) error {
		var err error
		first, err = Derive(tx, rec, "ev-test", contract.TargetConfig{})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if b.points != 0 || b.batches != 1 {
		t.Fatalf("handle reads: %d point, %d batch; want one batch", b.points, b.batches)
	}
	if len(first.Query) != 64 || len(first.Headers) != 64 {
		t.Fatal("projection lost fields")
	}
	var sealedBefore []byte
	if err := st.View(func(tx *store.Tx) error {
		sealedBefore = bytes.Clone(tx.GetRaw(bucketHandles, first.Path.Handle))
		for _, field := range first.Headers {
			r, found, err := Resolve(tx, "demo-web", field.ValueHandle)
			if err != nil || !found || r.Kind != KindHeaderValue || !strings.HasPrefix(r.Value, "header-private-") {
				return fmt.Errorf("header failed to resolve: %v %v", found, err)
			}
			if _, found, err := Resolve(tx, "other-target", field.ValueHandle); err != nil || found {
				return fmt.Errorf("cross-target resolution: %v %v", found, err)
			}
		}
		if bytes.Contains(sealedBefore, []byte("/bounded")) {
			return errors.New("plaintext path stored")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	b.points, b.batches = 0, 0
	if err := st.Update(func(tx *store.Tx) error {
		again, err := Derive(tx, rec, "ev-test", contract.TargetConfig{})
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(first, again) {
			return errors.New("projection changed on replay")
		}
		if !bytes.Equal(sealedBefore, tx.GetRaw(bucketHandles, first.Path.Handle)) {
			return errors.New("existing sealed handle was rewritten")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if b.points != 0 || b.batches != 1 {
		t.Fatalf("replay reads: %d point, %d batch", b.points, b.batches)
	}
}

func TestHandleBatchFailureAndSavepointDoNotPublish(t *testing.T) {
	st, b := handleStore(t)
	rec := handleRecord("/rollback")
	h := Handle(st.Key(), "demo-web", KindPath, "", "/rollback")
	b.failBatch = true
	err := st.Update(func(tx *store.Tx) error { _, err := Derive(tx, rec, "ev-test", contract.TargetConfig{}); return err })
	if !errors.Is(err, errHandleRead) {
		t.Fatalf("batch read failed but update returned %v", err)
	}
	b.failBatch = false
	if err := st.Update(func(tx *store.Tx) error {
		if tx.GetRaw(bucketHandles, h) != nil {
			return errors.New("failed batch published its handle")
		}
		sp := tx.Savepoint()
		if _, err := Derive(tx, rec, "ev-test", contract.TargetConfig{}); err != nil {
			return err
		}
		if _, found, err := Resolve(tx, "demo-web", h); err != nil || !found {
			return errors.New("handle absent in its writing transaction")
		}
		tx.RollbackTo(sp)
		if tx.GetRaw(bucketHandles, h) != nil {
			return errors.New("savepoint rollback kept handle")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.View(func(tx *store.Tx) error {
		if tx.GetRaw(bucketHandles, h) != nil {
			return errors.New("rolled-back handle committed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRecordPrefetchIsBoundedAndPublishesNothing(t *testing.T) {
	st, b := handleStore(t)
	records := make([]*contract.ProducerRecord, 128)
	for i := range records {
		records[i] = handleRecord(fmt.Sprintf("/prefetch/%d", i))
		for name := range records[i].HTTP.Request.Headers {
			records[i].HTTP.Request.Headers[name] = []string{fmt.Sprintf("record-%d-%s", i, name)}
		}
	}
	b.points, b.batches, b.maxBatch = 0, 0, 0
	if err := st.Update(func(tx *store.Tx) error {
		PrefetchRecords(tx, records)
		if b.points != 0 || b.batches != 1 || b.maxBatch != 4096 {
			return fmt.Errorf("prefetch cost %d/%d/%d", b.points, b.batches, b.maxBatch)
		}
		n := 0
		if err := tx.ForEach(bucketHandles, "", "", func(string, []byte) error { n++; return nil }); err != nil {
			return err
		}
		if n != 0 {
			return errors.New("prefetch registered handles")
		}
		// The cap leaves later records for normal registration, without losing
		// their handles or changing the derivation result.
		rec := records[len(records)-1]
		f, err := Derive(tx, rec, "ev-prefetch", contract.TargetConfig{})
		if err != nil {
			return err
		}
		if _, found, err := Resolve(tx, "demo-web", f.Path.Handle); err != nil || !found {
			return errors.New("bounded fallback lost a handle")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
