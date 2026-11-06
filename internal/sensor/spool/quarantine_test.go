package spool

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.etcd.io/bbolt"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

// openOpts opens the spool in dir with the key file beside it and the
// given options otherwise.
func openOpts(t *testing.T, dir string, o Options) *Spool {
	t.Helper()
	o.Dir, o.KeyFile, o.Installation = dir, filepath.Join(filepath.Dir(dir), "spool.key"), "inst"
	if _, err := os.Stat(o.KeyFile); err != nil {
		if _, err := seal.GenerateKeyFile(o.KeyFile, "sensor-spool"); err != nil {
			t.Fatal(err)
		}
	}
	s, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// gapRec is the gap record an agent seals to state a notice.
func gapRec(target string, count int64) *contract.SensorRecord {
	r := exec(target, "")
	r.Kind, r.Exec = contract.SensorGap, nil
	r.Gap = &contract.SensorGapInfo{Plane: contract.PlaneProcess, Reason: contract.GapExportLoss, FirstAt: r.Times.ObservedAt, LastAt: r.Times.ObservedAt, Count: count, CountKnown: true}
	return r
}

func quarantine(t *testing.T, s *Spool) map[string]quarantined {
	t.Helper()
	out := map[string]quarantined{}
	if err := s.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte(bucketQuarantine)).ForEach(func(k, v []byte) error {
			var q quarantined
			if err := json.Unmarshal(v, &q); err != nil {
				return err
			}
			out[string(k)] = q
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// Rebinding moves the old producer's queued records into the quarantine
// with what it takes to open them (KSL2-02): their sealed bytes, sealing
// context, key ID, producer, epoch and sequence. They open there to the
// records as sealed, keep their identities and are not in the new
// producer's outbox.
func TestRebindQuarantinesRecordsWithTheirContext(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openWith(t, dir, map[string]string{"shop": "sn-old"})
	ids, err := s.Commit([]*contract.SensorRecord{exec("shop", "a"), exec("shop", "b")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	keyID := s.key.ID()
	s.Close()

	s = openWith(t, dir, map[string]string{"shop": "sn-new"})
	defer s.Close()
	q := quarantine(t, s)
	if len(q) != 2 {
		t.Fatalf("quarantined %d records, want 2", len(q))
	}
	for i, id := range ids {
		e, ok := q[fmt.Sprintf("shop/%s/%016x", id.Epoch, id.Sequence)]
		if !ok || e.Producer != "sn-old" || e.Epoch != id.Epoch || e.Seq != id.Sequence || e.KeyID != keyID || e.Context != sealContext("shop", id.Epoch, id.Sequence) || !strings.Contains(e.Reason, "sn-old") {
			t.Fatalf("record %d quarantined as %+v", i, e)
		}
		plain, err := seal.OpenBytes(s.key, e.Context, e.Sealed, MaxRecordBytes)
		if err != nil {
			t.Fatalf("record %d does not open with its context: %v", i, err)
		}
		var rec contract.SensorRecord
		if err := json.Unmarshal(plain, &rec); err != nil || rec.Identity != id {
			t.Fatalf("record %d opened to %+v (%v), sealed as %+v", i, rec.Identity, err, id)
		}
	}
	if p, _ := s.PendingWindow("shop", 10, 1<<20); len(p) != 0 {
		t.Fatalf("quarantined records still in the outbox: %d", len(p))
	}
	n := s.Notices()
	if len(n) != 1 || n[0].Target != "shop" || n[0].Producer != "sn-old" || n[0].Epoch != ids[0].Epoch || n[0].ByPlane[contract.PlaneProcess] != 2 || n[0].Key == "" {
		t.Fatalf("notices %+v", n)
	}
	if st := s.Stats(); st.PayloadBytes != 0 || st.QuarantinedBytes == 0 {
		t.Fatalf("quarantined bytes still charged to the outbox: %+v", st)
	}
}

// The notice of a rebind's loss is replayed at every Open, without
// quarantining or counting anything again, until the commit that seals its
// gap record acknowledges it; that commit and the acknowledgement are one
// transaction. A commit that fails seals nothing and acknowledges nothing.
func TestNoticeSurvivesRestartsUntilItsGapIsSealed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openWith(t, dir, map[string]string{"shop": "sn-old"})
	if _, err := s.Commit([]*contract.SensorRecord{exec("shop", "a"), exec("shop", "b")}, nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = openWith(t, dir, map[string]string{"shop": "sn-new"})
	epoch, notice := s.Epoch("shop"), s.Notices()
	s.Close()
	// Restarts before the gap is sealed: the notice stays, once.
	for i := 0; i < 3; i++ {
		s = openWith(t, dir, map[string]string{"shop": "sn-new"})
		if n := s.Notices(); len(n) != 1 || n[0].Key != notice[0].Key || n[0].Total() != 2 {
			t.Fatalf("restart %d: notices %+v", i, n)
		}
		if st := s.Stats(); st.Quarantined != 2 || s.Epoch("shop") != epoch {
			t.Fatalf("restart %d quarantined again or changed epoch: %+v", i, st)
		}
		s.Close()
	}
	s = openWith(t, dir, map[string]string{"shop": "sn-new"})
	// A commit that fails acknowledges nothing.
	bad := gapRec("shop", 2)
	bad.Kind = "nonsense"
	if _, err := s.CommitChanges([]*contract.SensorRecord{bad}, Changes{AckNotices: []string{notice[0].Key}}); err == nil {
		t.Fatal("an invalid record committed")
	}
	if len(s.Notices()) != 1 {
		t.Fatal("a failed commit acknowledged the notice")
	}
	s.Close()
	s = openWith(t, dir, map[string]string{"shop": "sn-new"})
	if len(s.Notices()) != 1 {
		t.Fatal("a failed commit acknowledged the notice durably")
	}
	// The gap is sealed: the notice is gone, now and after a restart, and
	// the gap record is in the outbox.
	if _, err := s.CommitChanges([]*contract.SensorRecord{gapRec("shop", 2)}, Changes{AckNotices: []string{notice[0].Key}}); err != nil {
		t.Fatal(err)
	}
	if len(s.Notices()) != 0 {
		t.Fatal("acknowledged notice kept")
	}
	s.Close()
	s = openWith(t, dir, map[string]string{"shop": "sn-new"})
	defer s.Close()
	if n := s.Notices(); len(n) != 0 {
		t.Fatalf("acknowledged notice replayed: %+v", n)
	}
	p, err := s.PendingWindow("shop", 10, 1<<20)
	if err != nil || len(p) != 1 {
		t.Fatalf("gap record not durable: %d %v", len(p), err)
	}
	var rec contract.SensorRecord
	if err := json.Unmarshal(p[0].Record, &rec); err != nil || rec.Gap == nil || rec.Gap.Count != 2 || rec.Identity.Producer != "sn-new" {
		t.Fatalf("gap record %+v %v", rec, err)
	}
}

// Quarantining and the notice are one transaction with the rebind: a
// rebind that fails part way (here, a record that does not authenticate)
// leaves every record in its outbox, no notice and the old epoch.
func TestFailedRebindMovesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openWith(t, dir, map[string]string{"shop": "sn-old"})
	ids, err := s.Commit([]*contract.SensorRecord{exec("shop", "a"), exec("shop", "b")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte(recordsPrefix + "shop"))
		v := append([]byte(nil), b.Get(seqKey(2))...)
		v[len(v)-1] ^= 1
		return b.Put(seqKey(2), v)
	}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	keyFile := filepath.Join(filepath.Dir(dir), "spool.key")
	if _, err := Open(Options{Dir: dir, KeyFile: keyFile, Installation: "inst", Producers: map[string]string{"shop": "sn-new"}}); err == nil {
		t.Fatal("a rebind over a record that does not authenticate succeeded")
	}
	s = openWith(t, dir, map[string]string{"shop": "sn-old"})
	defer s.Close()
	if n, q := s.Notices(), quarantine(t, s); len(n) != 0 || len(q) != 0 || s.Epoch("shop") != ids[0].Epoch {
		t.Fatalf("failed rebind left notices %d, quarantine %d, epoch changed %v", len(n), len(q), s.Epoch("shop") != ids[0].Epoch)
	}
	if st := s.Stats(); st.Pending["shop"] != 2 || st.Quarantined != 0 {
		t.Fatalf("failed rebind moved records: %+v", st)
	}
}

// Each retired epoch keeps its own quarantined records and notice, and
// each notice is acknowledged on its own.
func TestRetiredEpochsKeepTheirOwnNotices(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openWith(t, dir, map[string]string{"shop": "sn-a"})
	if _, err := s.Commit([]*contract.SensorRecord{exec("shop", "a1"), exec("shop", "a2")}, nil); err != nil {
		t.Fatal(err)
	}
	epochA := s.Epoch("shop")
	s.Close()
	s = openWith(t, dir, map[string]string{"shop": "sn-b"})
	if _, err := s.Commit([]*contract.SensorRecord{exec("shop", "b1"), exec("shop", "b2"), exec("shop", "b3")}, nil); err != nil {
		t.Fatal(err)
	}
	epochB := s.Epoch("shop")
	s.Close()
	s = openWith(t, dir, map[string]string{"shop": "sn-c"})
	got := map[string]Notice{}
	for _, n := range s.Notices() {
		got[n.Producer] = n
	}
	if len(got) != 2 || got["sn-a"].Epoch != epochA || got["sn-a"].Total() != 2 || got["sn-b"].Epoch != epochB || got["sn-b"].Total() != 3 {
		t.Fatalf("notices %+v", got)
	}
	epochs := map[string]int{}
	for _, q := range quarantine(t, s) {
		epochs[q.Epoch]++
	}
	if epochs[epochA] != 2 || epochs[epochB] != 3 || len(epochs) != 2 {
		t.Fatalf("quarantine by epoch %v", epochs)
	}
	if _, err := s.CommitChanges([]*contract.SensorRecord{gapRec("shop", 2)}, Changes{AckNotices: []string{got["sn-a"].Key}}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = openWith(t, dir, map[string]string{"shop": "sn-c"})
	defer s.Close()
	if n := s.Notices(); len(n) != 1 || n[0].Key != got["sn-b"].Key {
		t.Fatalf("after acknowledging sn-a's notice: %+v", n)
	}
	if got := s.Settled()["shop"]; got.Producer != "sn-b" || got.Total() != 3 {
		t.Fatalf("settled view %+v", got)
	}
}

// A spool whose key was replaced while its state was kept (a reinstall
// that made new key Secrets) cannot be read. Open quarantines everything
// unread, records and pending events, under the old key's ID, notes the
// loss with its count (planes unknown; pending events' targets unknown)
// and starts new epochs, instead of failing the agent. A spool written
// before the key ID was recorded is recognized by its first record.
func TestReplacedKeyQuarantinesUnread(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "spool")
		s := openWith(t, dir, map[string]string{"shop": "sn-a", "blog": "sn-b"})
		if _, err := s.CommitChanges([]*contract.SensorRecord{exec("shop", "a"), exec("shop", "b"), exec("blog", "c")}, Changes{PendingAdd: map[string][]byte{"ev1": []byte(`{}`)}}); err != nil {
			t.Fatal(err)
		}
		oldKey, shopEpoch := s.key.ID(), s.Epoch("shop")
		if legacy {
			s.mu.Lock()
			s.meta.KeyID = ""
			err := s.db.Update(s.putMeta)
			s.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
		}
		s.Close()
		keyFile := filepath.Join(filepath.Dir(dir), "spool.key")
		if err := os.Remove(keyFile); err != nil {
			t.Fatal(err)
		}
		if _, err := seal.GenerateKeyFile(keyFile, "sensor-spool"); err != nil {
			t.Fatal(err)
		}
		s = openWith(t, dir, map[string]string{"shop": "sn-a", "blog": "sn-b"})
		byTarget := map[string]Notice{}
		for _, n := range s.Notices() {
			byTarget[n.Target] = n
		}
		if len(byTarget) != 3 || byTarget["shop"].ByPlane[""] != 2 || byTarget["shop"].Epoch != shopEpoch || byTarget["blog"].Total() != 1 || byTarget[""].Total() != 1 {
			t.Fatalf("legacy %v: notices %+v", legacy, byTarget)
		}
		want := oldKey
		if legacy {
			want = ""
		}
		for k, q := range quarantine(t, s) {
			if q.KeyID != want || len(q.Sealed) == 0 || q.Context == "" {
				t.Fatalf("legacy %v: %s quarantined as %+v", legacy, k, q)
			}
		}
		if st := s.Stats(); st.Quarantined != 4 || st.PayloadBytes != 0 || st.Pending["shop"] != 0 {
			t.Fatalf("legacy %v: %+v", legacy, st)
		}
		if ev, _, err := s.PendingEvents(10); err != nil || len(ev) != 0 {
			t.Fatalf("legacy %v: pending events %d %v", legacy, len(ev), err)
		}
		ids, err := s.Commit([]*contract.SensorRecord{exec("shop", "d")}, nil)
		if err != nil || ids[0].Sequence != 1 || ids[0].Epoch == shopEpoch {
			t.Fatalf("legacy %v: after the key change %+v %v", legacy, ids, err)
		}
		s.Close()
		// The new key is recorded: a restart quarantines nothing more.
		s = openWith(t, dir, map[string]string{"shop": "sn-a", "blog": "sn-b"})
		if st := s.Stats(); st.Quarantined != 4 || st.Pending["shop"] != 1 || len(s.Notices()) != 3 {
			t.Fatalf("legacy %v: restart after the key change: %+v", legacy, st)
		}
		s.Close()
	}
}

// A legacy spool (no key ID recorded) that opens with its key is kept.
func TestLegacySpoolWithItsKeyIsKept(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openWith(t, dir, map[string]string{"shop": "sn-a"})
	if _, err := s.Commit([]*contract.SensorRecord{exec("shop", "a")}, nil); err != nil {
		t.Fatal(err)
	}
	epoch := s.Epoch("shop")
	s.mu.Lock()
	s.meta.KeyID = ""
	err := s.db.Update(s.putMeta)
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = openWith(t, dir, map[string]string{"shop": "sn-a"})
	defer s.Close()
	if st := s.Stats(); st.Quarantined != 0 || st.Pending["shop"] != 1 || s.Epoch("shop") != epoch || len(s.Notices()) != 0 {
		t.Fatalf("legacy spool with its key: %+v", st)
	}
}

// The quarantine is bounded by age and bytes, oldest first. Purging the
// records does not withdraw the notice of their loss.
func TestQuarantinePurgePolicy(t *testing.T) {
	t0 := time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)
	now := t0
	clock := func() time.Time { return now }
	dir := filepath.Join(t.TempDir(), "spool")
	s := openOpts(t, dir, Options{Producers: map[string]string{"shop": "sn-a"}, Clock: clock, QuarantineMaxAge: time.Hour})
	if _, err := s.Commit([]*contract.SensorRecord{exec("shop", "a"), exec("shop", "b")}, nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = openOpts(t, dir, Options{Producers: map[string]string{"shop": "sn-b"}, Clock: clock, QuarantineMaxAge: time.Hour})
	s.Close()
	now = t0.Add(30 * time.Minute)
	s = openOpts(t, dir, Options{Producers: map[string]string{"shop": "sn-b"}, Clock: clock, QuarantineMaxAge: time.Hour})
	if st := s.Stats(); st.Purged != 0 || len(quarantine(t, s)) != 2 {
		t.Fatalf("purged within the age: %+v", st)
	}
	if _, err := s.Commit([]*contract.SensorRecord{exec("shop", "c")}, nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	now = t0.Add(45 * time.Minute)
	s = openOpts(t, dir, Options{Producers: map[string]string{"shop": "sn-c"}, Clock: clock, QuarantineMaxAge: time.Hour})
	s.Close()
	// Past the first rebind's age: its two records go, the second's stays.
	now = t0.Add(90 * time.Minute)
	s = openOpts(t, dir, Options{Producers: map[string]string{"shop": "sn-c"}, Clock: clock, QuarantineMaxAge: time.Hour})
	q := quarantine(t, s)
	if st := s.Stats(); st.Purged != 2 || len(q) != 1 || len(s.Notices()) != 2 {
		t.Fatalf("age purge: %+v, quarantine %d, notices %d", st, len(q), len(s.Notices()))
	}
	for _, e := range q {
		if e.Producer != "sn-b" {
			t.Fatalf("kept %+v", e)
		}
	}
	size := s.Stats().QuarantinedBytes
	if size <= 0 {
		t.Fatalf("quarantined bytes %d", size)
	}
	s.Close()
	// A byte bound below the one entry left purges it.
	s = openOpts(t, dir, Options{Producers: map[string]string{"shop": "sn-c"}, Clock: clock, QuarantineMaxAge: time.Hour, QuarantineMaxBytes: size - 1})
	defer s.Close()
	if st := s.Stats(); st.Purged != 3 || st.QuarantinedBytes != 0 || len(quarantine(t, s)) != 0 || len(s.Notices()) != 2 {
		t.Fatalf("byte purge: %+v", st)
	}
}

// The spool's stored meta, notices and quarantine entries are its own
// local state; a damaged one fails Open or is purged, and never panics
// the agent, whether or not the producer changes. Each input is loaded in
// a transaction that is rolled back (no file per input, no sync).
func FuzzOpenStoredState(f *testing.F) {
	f.Add([]byte(`{"targets":{"shop":{"epoch":"e","last_sequence":1,"producer":"sn-a"}},"key_id":"k"}`),
		[]byte(`{"key":"k","target":"shop","by_plane":{"process":2},"reason":"r","at":"2026-10-31T00:00:00Z"}`),
		[]byte(`{"reason":"r","at":"2026-10-31T00:00:00Z","context":"c","sealed":"AAAA"}`), true)
	f.Add([]byte(`{"targets":{"shop":{"epoch":"e","last_sequence":1}}}`), []byte(`null`), []byte(`{"at":"x"}`), true)
	f.Add([]byte(`{"targets":{"shop":null,"":{}},"used_bytes":-5}`), []byte(`{}`), []byte(`[]`), false)
	dir := f.TempDir()
	keyFile := filepath.Join(dir, "spool.key")
	if _, err := seal.GenerateKeyFile(keyFile, "sensor-spool"); err != nil {
		f.Fatal(err)
	}
	key, err := seal.LoadKeyFile(keyFile)
	if err != nil {
		f.Fatal(err)
	}
	db, err := bbolt.Open(filepath.Join(dir, "spool.db"), 0o600, &bbolt.Options{NoSync: true})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { db.Close() })
	// One record sealed under target shop, epoch e, sequence 1.
	rec := exec("shop", "a")
	rec.Identity = contract.EvidenceIdentity{Installation: "inst", Target: "shop", Producer: "sn-a", Epoch: "e", Sequence: 1}
	plain, _ := json.Marshal(rec)
	sealed, err := seal.SealBytes(key, sealContext("shop", "e", 1), plain)
	if err != nil {
		f.Fatal(err)
	}
	rollback := errors.New("rollback")
	f.Fuzz(func(t *testing.T, meta, notice, quarantined []byte, rebind bool) {
		producer := "sn-a"
		if rebind {
			producer = "sn-b"
		}
		s := &Spool{db: db, key: key, opts: Options{Installation: "inst", Producers: map[string]string{"shop": producer}}, clock: time.Now}
		err := db.Update(func(tx *bbolt.Tx) error {
			for _, b := range []string{bucketMeta, bucketNotices, bucketQuarantine, recordsPrefix + "shop"} {
				if _, err := tx.CreateBucketIfNotExists([]byte(b)); err != nil {
					return err
				}
			}
			for _, kv := range []struct {
				b, k string
				v    []byte
			}{{bucketMeta, "meta", meta}, {bucketNotices, "fuzzed", notice}, {bucketQuarantine, "fuzzed", quarantined}, {recordsPrefix + "shop", string(seqKey(1)), sealed}} {
				if err := tx.Bucket([]byte(kv.b)).Put([]byte(kv.k), kv.v); err != nil {
					return err
				}
			}
			if err := s.load(tx); err != nil {
				return err
			}
			for _, n := range s.Notices() {
				n.Total()
			}
			s.Settled()
			if m := s.meta.Targets["shop"]; m == nil || m.Producer != producer {
				t.Fatalf("shop after load: %+v", m)
			}
			return rollback
		})
		if err != nil && !errors.Is(err, rollback) {
			return
		}
	})
}
