package spool

import (
	"bytes"
	"errors"
	"github.com/drost-ai/sentry/internal/contract"
	"go.etcd.io/bbolt"
	"path/filepath"
	"testing"
	"time"
)

func exactLogicalBytes(t *testing.T, s *Spool) int64 {
	t.Helper()
	var n int64
	if err := s.db.View(func(tx *bbolt.Tx) error {
		return tx.ForEach(func(_ []byte, b *bbolt.Bucket) error {
			return b.ForEach(func(k, v []byte) error { n += int64(len(k) + len(v)); return nil })
		})
	}); err != nil {
		t.Fatal(err)
	}
	return n
}
func TestSpoolAccountingIncludesEveryPersistentClass(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openSpool(t, dir, 0)
	ids, err := s.Commit([]*contract.SensorRecord{exec("shop", "one"), exec("shop", "two")}, map[string][]byte{"cursor": bytes.Repeat([]byte("private"), 48)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitChanges(nil, Changes{PendingAdd: map[string][]byte{"pending": []byte("unattributed")}}); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkRejected("shop", []uint64{ids[0].Sequence}, "permanent refusal"); err != nil {
		t.Fatal(err)
	}
	st := s.Stats()
	if st.UsedBytes != exactLogicalBytes(t, s) || st.FileBytes <= 0 {
		t.Fatal("persistent bytes omitted", st)
	}
	for _, class := range []string{"records", bucketCursors, bucketPending, bucketRejected, bucketMeta, bucketUsage} {
		if st.ClassBytes[class] <= 0 {
			t.Fatal("missing class", class, st.ClassBytes)
		}
	}
	if st.UsedBytes <= st.PayloadBytes {
		t.Fatal("legacy payload counter still advertised as full usage", st)
	}
	s.Close()
	s = openSpool(t, dir, 0)
	defer s.Close()
	if st := s.Stats(); st.UsedBytes != exactLogicalBytes(t, s) {
		t.Fatal("reopen changed accounting", st)
	}
}
func TestCursorOnlyWriteCannotBypassSpoolQuota(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openSpool(t, dir, 64)
	defer s.Close()
	before := s.Stats().UsedBytes
	if _, err := s.Commit(nil, map[string][]byte{"cursor": bytes.Repeat([]byte("x"), 334)}); !errors.Is(err, ErrFull) {
		t.Fatal("cursor bypassed quota", err)
	}
	if raw, err := s.ReadCursor("cursor"); err != nil || raw != nil {
		t.Fatal("refused cursor advanced progress", err)
	}
	if s.Stats().UsedBytes != before {
		t.Fatal("refused transaction changed usage")
	}
}
func TestReplacingPendingValueDoesNotDoubleCount(t *testing.T) {
	s := openSpool(t, filepath.Join(t.TempDir(), "spool"), 0)
	defer s.Close()
	for _, value := range []string{"first", "a longer replacement", "last"} {
		if _, err := s.CommitChanges(nil, Changes{PendingAdd: map[string][]byte{"same": []byte(value)}}); err != nil {
			t.Fatal(err)
		}
		if st := s.Stats(); st.UsedBytes != exactLogicalBytes(t, s) {
			t.Fatal("pending overwrite double counted", st)
		}
	}
}

func TestRejectionDetailRetiresOnlyAfterConfirmedSettlement(t *testing.T) {
	s := openSpool(t, filepath.Join(t.TempDir(), "spool"), 0)
	defer s.Close()
	ids, err := s.Commit([]*contract.SensorRecord{exec("shop", "rejected")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkRejected("shop", []uint64{1}, "permanent refusal"); err != nil {
		t.Fatal(err)
	}
	state := contract.ProducerState{Target: "shop", Producer: "sns-node1", Epochs: []contract.ProducerEpoch{{Target: "shop", Producer: "sns-node1", Epoch: ids[0].Epoch}}}
	req, err := s.PrepareSettlement("shop", state)
	if err != nil || req == nil {
		t.Fatal(req, err)
	}
	key := rejectedKey("shop", req.Epoch, 1)
	present := func() bool {
		found := false
		s.db.View(func(tx *bbolt.Tx) error { found = tx.Bucket([]byte(bucketRejected)).Get(key) != nil; return nil })
		return found
	}
	if !present() {
		t.Fatal("rejection history removed before floor confirmation")
	}
	bad := contract.SettlementReceipt{Format: contract.FormatSettlementReceipt, Epoch: req.Epoch, ReplayFloor: 2, SettledAt: time.Now()}
	if err := s.ConfirmSettlement("shop", *req, bad); err == nil || !present() {
		t.Fatal("bad receipt retired history", err)
	}
	bad.ReplayFloor = 1
	if err := s.ConfirmSettlement("shop", *req, bad); err != nil {
		t.Fatal(err)
	}
	if present() {
		t.Fatal("settled terminal rejection detail retained forever")
	}
	if st := s.Stats(); st.UsedBytes != exactLogicalBytes(t, s) {
		t.Fatal("retirement not accounted", st)
	}
}
