package store

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

func stageInline(t *testing.T, s *Store, rec *contract.ProducerRecord, bodies map[string][]byte) []StageResult {
	t.Helper()
	var in []InlineBlob
	for _, part := range []string{contract.PartRequestBody, contract.PartResponseBody} {
		if data := bodies[part]; len(data) > 0 {
			in = append(in, InlineBlob{Epoch: rec.Identity.Epoch, Seq: rec.Identity.Sequence, Part: part, SHA256: digest(data), Data: data})
		}
	}
	res, err := s.StageBlobs(binding, in)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func blobMetaOf(t *testing.T, s *Store, blobID string) (meta blobMeta, body []byte) {
	t.Helper()
	s.View(func(tx *Tx) error {
		tx.Get(bucketBlobs, blobID, &meta)
		if raw := tx.GetRaw(bucketBodies, blobID); raw != nil {
			body = append([]byte(nil), raw...)
		}
		return nil
	})
	return meta, body
}

// SC-14: bodies delivered inline up to CatalogBodyMax are stored sealed in
// the catalog by the staging transaction (no file); larger ones stay
// files. Reads, prefixes, verification, index validation, backup leases,
// eviction and raw expiry treat both the same way.
func TestCatalogStoredBodies(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	epoch := contract.NewEpoch()
	if _, err := s.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	small := bytes.Repeat([]byte("s"), 4096)
	large := bytes.Repeat([]byte("L"), CatalogBodyMax+1)
	rec := makeRecord(epoch, 1, "/upload", nil, small, large)
	res := stageInline(t, s, rec, map[string][]byte{contract.PartRequestBody: small, contract.PartResponseBody: large})
	if res[0].Err != nil || res[1].Err != nil {
		t.Fatalf("staging: %+v", res)
	}
	smallID, largeID := res[0].Receipt.BlobID, res[1].Receipt.BlobID
	if m, body := blobMetaOf(t, s, smallID); !m.Catalog || len(body) == 0 || bytes.Contains(body, small[:64]) {
		t.Fatalf("small body: catalog %v, %d sealed bytes", m.Catalog, len(body))
	}
	if _, err := os.Stat(s.blobPath(smallID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a catalog-stored body also has a file")
	}
	if m, body := blobMetaOf(t, s, largeID); m.Catalog || body != nil {
		t.Fatal("a large body was stored in the catalog")
	}
	if _, err := os.Stat(s.blobPath(largeID)); err != nil {
		t.Fatalf("large body file: %v", err)
	}
	receipt, err := s.CommitRecord(binding, rec, project)
	if err != nil {
		t.Fatal(err)
	}
	id := receipt.EvidenceID
	if m, _ := blobMetaOf(t, s, smallID); !m.Catalog || m.State != "committed" {
		t.Fatalf("committed meta %+v", m)
	}
	for part, want := range map[string][]byte{contract.PartRequestBody: small, contract.PartResponseBody: large} {
		body, err := s.OpenBody(id, part)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(body)
		body.Close()
		if err != nil || !bytes.Equal(got, want) || !body.Verified() || body.Source != SourceLocal {
			t.Fatalf("%s: %v", part, err)
		}
	}
	if err := s.VerifyRecord(id); err != nil {
		t.Fatal(err)
	}
	s.View(func(tx *Tx) error {
		p, err := tx.BlobPrefix(id, contract.PartRequestBody, 10)
		if err != nil || string(p) != "ssssssssss" {
			t.Fatalf("prefix %q %v", p, err)
		}
		return nil
	})
	var ids []string
	s.View(func(tx *Tx) error {
		var rel func()
		ids, rel, err = tx.LeaseCommittedBlobs()
		rel()
		return err
	})
	if len(ids) != 1 || ids[0] != largeID {
		t.Fatalf("backup lease names %v; only the file %s travels outside the snapshot", ids, largeID)
	}
	validate := func() []Problem {
		var p []Problem
		s.View(func(tx *Tx) error { p, err = tx.ValidateIndexes(10); return err })
		return p
	}
	if p := validate(); len(p) != 0 {
		t.Fatalf("problems %v", p)
	}
	// A missing body row is reported, never invented.
	var saved []byte
	s.Update(func(tx *Tx) error {
		saved = append([]byte(nil), tx.GetRaw(bucketBodies, smallID)...)
		return tx.Delete(bucketBodies, smallID)
	})
	if p := validate(); len(p) != 1 || p[0].Check != "blob_body" {
		t.Fatalf("problems %v", p)
	}
	s.Update(func(tx *Tx) error { return tx.PutRaw(bucketBodies, smallID, saved) })
	// A tampered body fails verification instead of reading as complete.
	s.Update(func(tx *Tx) error {
		bad := append([]byte(nil), saved...)
		bad[len(bad)-20] ^= 1
		return tx.PutRaw(bucketBodies, smallID, bad)
	})
	if err := s.VerifyRecord(id); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("tampered body: %v", err)
	}
	s.Update(func(tx *Tx) error { return tx.PutRaw(bucketBodies, smallID, saved) })
	// Eviction drops the body row with the record's local bytes.
	if err := s.EvictLocal(id, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, body := blobMetaOf(t, s, smallID); body != nil {
		t.Fatal("evicted body kept in the catalog")
	}
	if _, err := os.Stat(s.blobPath(largeID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("evicted file kept")
	}
	// Raw expiry drops it in the expiry transaction.
	rec2 := makeRecord(epoch, 2, "/upload", nil, small, nil)
	res = stageInline(t, s, rec2, map[string][]byte{contract.PartRequestBody: small})
	if _, err := s.CommitRecord(binding, rec2, project); err != nil {
		t.Fatal(err)
	}
	var files []string
	if err := s.Update(func(tx *Tx) error {
		files, err = tx.ExpireRaw(rec2.Identity.EvidenceID(), "test")
		return err
	}); err != nil || len(files) != 0 {
		t.Fatalf("expiry: %v files %v", err, files)
	}
	if _, body := blobMetaOf(t, s, res[0].Receipt.BlobID); body != nil {
		t.Fatal("expired body kept in the catalog")
	}
	if _, err := s.OpenBody(rec2.Identity.EvidenceID(), contract.PartRequestBody); !errors.Is(err, ErrExpired) {
		t.Fatalf("read after expiry: %v", err)
	}
	// A digest mismatch stages nothing.
	rec3 := makeRecord(epoch, 3, "/upload", nil, small, nil)
	bad, err := s.StageBlobs(binding, []InlineBlob{{Epoch: epoch, Seq: 3, Part: contract.PartRequestBody, SHA256: digest(small), Data: append([]byte("x"), small[1:]...)}})
	if err != nil || bad[0].Err == nil {
		t.Fatalf("mismatch staged: %+v %v", bad, err)
	}
	s.View(func(tx *Tx) error {
		if tx.GetRaw(bucketStaged, stagedKey(rec3.Identity.EvidenceID(), contract.PartRequestBody)) != nil {
			t.Fatal("a mismatched body left a staging row")
		}
		return nil
	})
}
