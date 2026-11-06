package spool

import (
	"bytes"
	"crypto/sha256"
	"encoding"
	"encoding/json"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
	"go.etcd.io/bbolt"
	"os"
	"path/filepath"
	"testing"
)

func sensitiveCursor(t *testing.T) []byte {
	t.Helper()
	h := sha256.New()
	h.Write([]byte("private-log-tail-marker-83c1"))
	state, err := h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{"hash": state, "offset": 19})
	return out
}
func TestSensorCheckpointSealsContentBearingHashState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openSpool(t, dir, 0)
	cursor := sensitiveCursor(t)
	if _, err := s.Commit(nil, map[string][]byte{"cri:pod/container": cursor}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.ReadCursor("cri:pod/container"); err != nil || !bytes.Equal(got, cursor) {
		t.Fatal("checkpoint round trip", err)
	}
	if err := s.db.View(func(tx *bbolt.Tx) error {
		raw := tx.Bucket([]byte(bucketCursors)).Get([]byte("cri:pod/container"))
		var decoded map[string]any
		if json.Unmarshal(raw, &decoded) == nil {
			t.Fatal("checkpoint stored as unsealed JSON")
		}
		var old meta
		if json.Unmarshal(tx.Bucket([]byte(bucketMeta)).Get([]byte("meta")), &old) == nil {
			t.Fatal("old spool reader was not fenced")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	raw, err := os.ReadFile(filepath.Join(dir, "spool.db"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("private-log-tail-marker-83c1")) {
		t.Fatal("log tail stored in plaintext")
	}
	s = openSpool(t, dir, 0)
	defer s.Close()
	if got, err := s.ReadCursor("cri:pod/container"); err != nil || !bytes.Equal(got, cursor) {
		t.Fatal("restart lost checkpoint", err)
	}
}
func TestLegacyCheckpointMigratesAndChangedContextFails(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openSpool(t, dir, 0)
	cursor := sensitiveCursor(t)
	if err := s.db.Update(func(tx *bbolt.Tx) error {
		raw, _ := json.Marshal(s.meta)
		if err := tx.Bucket([]byte(bucketMeta)).Put([]byte("meta"), raw); err != nil {
			return err
		}
		return tx.Bucket([]byte(bucketCursors)).Put([]byte("old"), cursor)
	}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = openSpool(t, dir, 0)
	if got, err := s.ReadCursor("old"); err != nil || !bytes.Equal(got, cursor) {
		t.Fatal("legacy migration lost progress", err)
	}
	if err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(bucketCursors))
		return b.Put([]byte("other"), append([]byte(nil), b.Get([]byte("old"))...))
	}); err != nil {
		t.Fatal(err)
	}
	if value, err := s.ReadCursor("other"); err == nil || value != nil {
		t.Fatal("swapped checkpoint accepted", err)
	}
	opts := s.opts
	s.Close()
	if reopened, err := Open(opts); err == nil {
		reopened.Close()
		t.Fatal("corrupt checkpoint startup silently reset progress")
	}
}
func TestFailedCheckpointCommitKeepsPriorCursor(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openSpool(t, dir, 0)
	defer s.Close()
	if _, err := s.Commit(nil, map[string][]byte{"cursor": []byte("prior")}); err != nil {
		t.Fatal(err)
	}
	bad := exec("shop", "x")
	bad.Kind = "invalid"
	if _, err := s.Commit([]*contract.SensorRecord{bad}, map[string][]byte{"cursor": []byte("new")}); err == nil {
		t.Fatal("invalid record committed")
	}
	got, err := s.ReadCursor("cursor")
	if err != nil || string(got) != "prior" {
		t.Fatal("failed batch advanced checkpoint", err)
	}
}

func TestCheckpointKeyReplacementRefusesWithoutAdvancingState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openSpool(t, dir, 0)
	cursor := sensitiveCursor(t)
	if _, err := s.Commit([]*contract.SensorRecord{exec("shop", "pending")}, map[string][]byte{"checkpoint": cursor}); err != nil {
		t.Fatal(err)
	}
	opts := s.opts
	epoch := s.Epoch("shop")
	s.Close()
	other := filepath.Join(filepath.Dir(dir), "other.key")
	if _, err := seal.GenerateKeyFile(other, "replacement"); err != nil {
		t.Fatal(err)
	}
	bad := opts
	bad.KeyFile = other
	if opened, err := Open(bad); err == nil {
		opened.Close()
		t.Fatal("wrong key silently reset checkpoint")
	}
	s, err := Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Epoch("shop") != epoch {
		t.Fatal("failed open advanced epoch")
	}
	got, err := s.ReadCursor("checkpoint")
	if err != nil || !bytes.Equal(got, cursor) {
		t.Fatal("failed open changed progress", err)
	}
	pending, err := s.PendingWindow("shop", 10, 1<<20)
	if err != nil || len(pending) != 1 {
		t.Fatal("failed open discarded outbox", len(pending), err)
	}
}
