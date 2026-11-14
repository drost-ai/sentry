package retention_test

import (
	"bytes"
	"io"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/migrate"
	"github.com/drost-ai/sentry/internal/store"
)

// commitComposed commits a record with its body in one transaction, as the
// inline commit composition does. Only such a record can take its body rows
// into an HTTP group.
func (e *env) commitComposed(uri string, body []byte) string {
	e.t.Helper()
	e.seq++
	rec := record(e.binding, e.epoch, e.seq, e.now(), uri, body)
	res, err := e.st.CommitRecordsWithInline(e.binding, []*contract.ProducerRecord{rec},
		[]store.InlineBlob{{Epoch: e.epoch, Seq: e.seq, Part: contract.PartRequestBody, SHA256: sum(body), Data: body}}, []int{0}, e.ing.Project)
	if err != nil || len(res) != 1 || res[0].Err != nil {
		e.t.Fatalf("composed commit: %v %+v", err, res)
	}
	return res[0].Receipt.EvidenceID
}

// A body staged before its record's commit, or held as a file, keeps the
// whole record on the ordinary path even with admission on: its blob rows
// already exist as ordinary rows.
func TestRecordWithAnEarlierStagedBodyStaysOrdinary(t *testing.T) {
	e := newEnv(t)
	e.groupedHTTP = true
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 64, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	composed := e.commitComposed("/api/items/composed", []byte("composed body"))
	stagedEarlier := e.commitInline("/api/items/staged", []byte("catalog body staged in an earlier transaction"))
	fileBacked := e.commit("/api/items/file", bytes.Repeat([]byte("file body "), store.CatalogBodyMax/8))
	if err := e.st.View(func(tx *store.Tx) error {
		for id, want := range map[string]bool{composed: true, stagedEarlier: false, fileBacked: false} {
			g, err := tx.EvidenceGroupFor(id)
			if err != nil {
				return err
			}
			if (g != nil) != want {
				t.Fatalf("%s grouped %v, want %v", id, g != nil, want)
			}
			blobs, err := tx.BlobRowGroups(id)
			if err != nil {
				return err
			}
			for part, where := range blobs {
				if want && where != [3]string{g.DerivedID(), g.RawID(), g.DerivedID()} {
					t.Fatalf("composed record: blob rows of %s in %q", part, where)
				}
				if !want && where != [3]string{} {
					t.Fatalf("an ordinary record has blob rows of %s in a group: %q", part, where)
				}
			}
			if len(blobs) != 1 {
				t.Fatalf("%s: %d body parts", id, len(blobs))
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{composed: "composed body", stagedEarlier: "catalog body staged in an earlier transaction"} {
		r, err := e.st.OpenBody(id, contract.PartRequestBody)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		r.Close()
		if err != nil || string(got) != want {
			t.Fatalf("body of %s: %q %v", id, got, err)
		}
	}
}

// A backup of a catalog holding HTTP groups is a complete copy, and its
// verification covers the bodies held in those groups: each is counted,
// opened and compared with its keyed digest, and a damaged or missing one
// fails the check. (The verification used to scan only the ordinary blob
// rows, which is why backup was refused on such catalogs until it was
// taught to read through the store's group-aware reader.)
func TestBackupVerifiesBodiesHeldInHTTPGroups(t *testing.T) {
	e := newEnv(t)
	e.groupedHTTP = true
	e.journal = store.JournalLimits{RetainSeconds: 600}
	e.reopen()
	cfg := store.GroupRetention{CustodyMode: store.SealedGroupCustodyV1, ArchiveClass: e.ar.Config().Class, CustodyOverdueNanos: int64(e.ar.Config().OverdueAfter), ArchiveMaxRecords: 256, BucketSeconds: 10, RawSeconds: 60, DerivedSeconds: 60, JournalSeconds: 600, HistorySeconds: 600, Slots: 64, MaxRecords: 1000, MaxSources: 8, MaxProtectedRecords: 32, MaxProtectedBytes: 16 << 20}
	if err := e.st.ConfigureEvidenceGroups(cfg); err != nil {
		t.Fatal(err)
	}
	grouped := e.commitComposed("/api/items/grouped", []byte("a body held in an HTTP group"))
	e.commitInline("/api/items/staged", []byte("a catalog body staged in an earlier transaction"))
	e.commit("/api/items/file", bytes.Repeat([]byte("file body "), store.CatalogBodyMax/8))
	if g := e.httpGroupOf(grouped); g == "" {
		t.Fatal("fixture: the composed exchange is not in an HTTP group")
	}
	dir := filepath.Join(t.TempDir(), "backup")
	if _, err := migrate.Backup(ctx, migrate.SnapshotSource{Store: e.st}, dir); err != nil {
		t.Fatal("backup of a catalog holding an HTTP group:", err)
	}
	snapshot, blobs := filepath.Join(dir, "catalog.snapshot.db"), filepath.Join(dir, "blobs")
	verify := func() store.PayloadCheck {
		t.Helper()
		snap, err := boltcat.OpenReadOnly(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		defer snap.Close()
		check, err := e.st.VerifyPayloads(ctx, snap, blobs)
		if err != nil {
			t.Fatal(err)
		}
		return check
	}
	whole := verify()
	if whole.Required < 3 || whole.Catalog != 2 || whole.Files != 1 || whole.MissingCount != 0 || whole.CorruptCount != 0 {
		t.Fatalf("verification of the whole backup: %+v", whole)
	}
	// The grouped body's rows in the snapshot, by namespace.
	edit := func(namespace string, change func(tx catalog.Tx, bucket string, key, value []byte) error) {
		t.Helper()
		snap, err := boltcat.Open(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		defer snap.Close()
		touched := 0
		if err := snap.Update(ctx, func(tx catalog.Tx) error {
			buckets, err := catalog.ListBuckets(tx)
			if err != nil {
				return err
			}
			for _, bucket := range buckets {
				if _, name, alias := catalog.ParseGroupBucket(bucket); !alias || name != namespace {
					continue
				}
				var keys, values [][]byte
				if err := tx.Scan(bucket, catalog.ScanOptions{}, func(k, v []byte) error {
					keys, values = append(keys, bytes.Clone(k)), append(values, bytes.Clone(v))
					return nil
				}); err != nil {
					return err
				}
				for i := range keys {
					touched++
					if err := change(tx, bucket, keys[i], values[i]); err != nil {
						return err
					}
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if touched != 1 {
			t.Fatalf("fixture: %d rows of %s in group storage, want the one grouped body", touched, namespace)
		}
	}
	var original []byte
	edit("blob_bodies", func(tx catalog.Tx, bucket string, k, v []byte) error {
		original = v
		damaged := bytes.Clone(v)
		damaged[len(damaged)/2] ^= 1
		return tx.Put(bucket, k, damaged)
	})
	if got := verify(); got.CorruptCount != 1 || got.MissingCount != 0 {
		t.Fatalf("a damaged body in an HTTP group was not reported: %+v", got)
	}
	edit("blob_bodies", func(tx catalog.Tx, bucket string, k, _ []byte) error { return tx.Put(bucket, k, original) })
	if got := verify(); got.CorruptCount != 0 || got.MissingCount != 0 {
		t.Fatalf("fixture: the repaired backup does not verify: %+v", got)
	}
	edit("blob_digests", func(tx catalog.Tx, bucket string, k, v []byte) error {
		damaged := bytes.Clone(v)
		damaged[0] ^= 1
		return tx.Put(bucket, k, damaged)
	})
	if got := verify(); got.CorruptCount != 1 {
		t.Fatalf("a body in an HTTP group with a wrong digest was not reported: %+v", got)
	}
}

// httpGroupOf returns the HTTP evidence group holding id, or "".
func (e *env) httpGroupOf(id string) string {
	e.t.Helper()
	out := ""
	if err := e.st.View(func(tx *store.Tx) error {
		g, err := tx.EvidenceGroupFor(id)
		if g != nil && g.Kind == store.GroupKindHTTP {
			out = g.ID
		}
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return out
}
