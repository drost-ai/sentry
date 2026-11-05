package retention_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

type segmentReads struct {
	armed             atomic.Bool
	mu                sync.Mutex
	records, maxBatch int
}

func (p *segmentReads) check(bucket string, keys [][]byte) error {
	if !p.armed.Load() {
		return nil
	}
	switch bucket {
	case "observations", "sensor_observations", "blobs", "blob_bodies", "record_envelopes", "metadata_outcome_references", "deletion_catalog_pairs":
		return fmt.Errorf("segment check loaded unused %s", bucket)
	}
	if bucket == "deletion_intent_of" {
		for _, k := range keys {
			if strings.HasPrefix(string(k), "raw\x00") || strings.HasPrefix(string(k), "derived\x00") {
				return fmt.Errorf("segment check loaded an individual outcome alias")
			}
		}
	}
	if bucket == "records" {
		p.mu.Lock()
		p.records += len(keys)
		p.maxBatch = max(p.maxBatch, len(keys))
		p.mu.Unlock()
	}
	return nil
}

type segmentReadBackend struct {
	catalog.Backend
	p *segmentReads
}
type segmentReadTx struct {
	catalog.Tx
	p *segmentReads
}

func (t segmentReadTx) Get(b string, k []byte) ([]byte, error) {
	if err := t.p.check(b, [][]byte{k}); err != nil {
		return nil, err
	}
	return t.Tx.Get(b, k)
}
func (t segmentReadTx) GetMany(b string, keys [][]byte) (map[string][]byte, error) {
	if err := t.p.check(b, keys); err != nil {
		return nil, err
	}
	if r, ok := t.Tx.(catalog.BatchReader); ok {
		return r.GetMany(b, keys)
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
func (t segmentReadTx) WriteBatch(b catalog.Batch) error {
	if w, ok := t.Tx.(catalog.BatchWriter); ok {
		return w.WriteBatch(b)
	}
	for i := range b.PutKeys {
		if err := t.Tx.Put(b.PutBuckets[i], b.PutKeys[i], b.PutValues[i]); err != nil {
			return err
		}
	}
	for i := range b.DeleteKeys {
		if err := t.Tx.Delete(b.DeleteBuckets[i], b.DeleteKeys[i]); err != nil {
			return err
		}
	}
	for i := range b.CounterBuckets {
		if err := t.Tx.SetCounter(b.CounterBuckets[i], b.CounterValues[i]); err != nil {
			return err
		}
	}
	return nil
}
func (b *segmentReadBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	return b.Backend.Update(ctx, func(tx catalog.Tx) error { return fn(segmentReadTx{tx, b.p}) })
}
func (b *segmentReadBackend) View(ctx context.Context, fn func(catalog.Tx) error) error {
	return b.Backend.View(ctx, func(tx catalog.Tx) error { return fn(segmentReadTx{tx, b.p}) })
}

func TestSegmentEligibilityReadsOnlyBoundedFactsAndKeepsGuards(t *testing.T) {
	for _, mode := range []string{"early_blocker", "complete", "hold", "claim", "archive_pending", "consumer_pending", "disabled"} {
		t.Run(mode, func(t *testing.T) {
			e := newEnv(t)
			if e.dsn == "" {
				t.Skip("database read-shape check uses real PostgreSQL")
			}
			n := 12
			if mode == "early_blocker" || mode == "complete" {
				n = 600
			}
			ids := make([]string, 0, n)
			for i := 0; i < n; i++ {
				ids = append(ids, e.commitInline(fmt.Sprintf("/segment-facts/%d", i), []byte("body")))
			}
			e.archiveAll()
			seg := e.segmentOf(ids[0])
			if seg == nil || len(seg.Entries) != n {
				t.Fatal("fixture did not produce one segment")
			}
			spec := e.spec(time.Hour, time.Hour)
			if mode == "disabled" {
				spec.Enabled = false
			}
			e.apply(spec)
			if mode != "early_blocker" {
				if err := e.st.Update(func(tx *store.Tx) error {
					for _, id := range ids {
						if _, err := tx.ExpireRaw(id, "segment-check fixture"); err != nil {
							return err
						}
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			if err := e.st.Update(func(tx *store.Tx) error {
				id := ids[n-1]
				switch mode {
				case "hold":
					return tx.PutRaw("held", id+"\x00guard", nil)
				case "claim":
					return tx.PutRaw("preservation_claims", id+"\x00guard", nil)
				case "archive_pending":
					c, err := archive.GetCustody(tx, id)
					if err != nil {
						return err
					}
					c.State = contract.ArchivePending
					return tx.Put("custody", id, c)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			probe := &segmentReads{}
			e.wrapCatalog = func(b catalog.Backend) catalog.Backend { return &segmentReadBackend{b, probe} }
			if mode == "consumer_pending" {
				e.protected = []string{"detector"}
			}
			e.reopen()
			lease, err := work.Acquire(e.st, retention.LeaseName, "segment-facts", time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			var item *work.Item
			if err := e.st.Update(func(tx *store.Tx) error {
				if err := work.Enqueue(tx, retention.Queue, work.LaneBulk, "s:"+seg.ID, e.now(), nil); err != nil {
					return err
				}
				var err error
				item, err = work.Get(tx, retention.Queue, "s:"+seg.ID)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			probe.armed.Store(true)
			err = e.ret.Handle(ctx, lease, *item)
			probe.armed.Store(false)
			if err != nil {
				t.Fatal(err)
			}
			probe.mu.Lock()
			count, maxBatch := probe.records, probe.maxBatch
			probe.mu.Unlock()
			if maxBatch > 256 {
				t.Fatalf("unbounded fact load: %d", maxBatch)
			}
			if mode == "early_blocker" && count != 256 {
				t.Fatalf("early blocker did not stop later chunks: read%d", count)
			}
			if mode == "complete" && count != n {
				t.Fatalf("not all members checked: read%d want%d", count, n)
			}
			versions := e.versions()
			deleted := !versions[seg.ObjectKey+"@"+seg.VersionID] && !versions[seg.ManifestKey+"@"+seg.ManifestVer]
			if deleted != (mode == "complete") {
				t.Fatalf("guard%s: deleted=%v", mode, deleted)
			}
			t.Logf("%s: %d record rows, largest batch%d, deleted%v", mode, count, maxBatch, deleted)
		})
	}
}
