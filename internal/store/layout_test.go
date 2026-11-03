package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/boltcat"
	"github.com/drost-ai/sentry/internal/contract"
)

// KS-19 Q-01 R1: record rows apart from their sealed envelopes. These run
// on the configured catalog (SENTRY_TEST_CATALOG=postgresql for
// PostgreSQL).

var layoutSensor = ProducerBinding{Principal: "pr_bbbbbbbbbbbbbbbbbbbbbbbbbb", Target: "demo-web", Producer: "sn-layout"}

const layoutEpoch = "layoutepoch00000aaaa"

// commitSensor commits one sensor exec record of the layout test's
// producer (registering its source and epoch on first use).
func commitSensor(t *testing.T, s *Store, seq uint64) string {
	t.Helper()
	cluster := contract.ClusterIncarnation(strings.Repeat("c", 64), "9d2643e6-2801-41b6-815c-f53dc14edde8")
	const node = "2e98199c-4708-415c-bb8f-fd7322eb5a14"
	if err := s.Update(func(tx *Tx) error {
		return tx.PutSensorSource(contract.SensorSource{Format: contract.FormatSensorSource, Target: layoutSensor.Target, Producer: layoutSensor.Producer, Cluster: cluster, NodeUID: node,
			Kinds: []string{contract.SensorProcessExec}, Planes: []string{contract.PlaneProcess}, CreatedAt: time.Now().UTC()})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterEpoch(layoutSensor, layoutEpoch); err != nil {
		t.Fatal(err)
	}
	res, err := s.CommitSensorRecords(layoutSensor, []*contract.SensorRecord{layoutSensorRecord(seq)}, nil)
	if err != nil || res[0].Err != nil {
		t.Fatalf("sensor commit: %v %v", err, res)
	}
	return res[0].Receipt.EvidenceID
}

// layoutSensorRecord is the layout test producer's sensor exec record at
// seq.
func layoutSensorRecord(seq uint64) *contract.SensorRecord {
	cluster := contract.ClusterIncarnation(strings.Repeat("c", 64), "9d2643e6-2801-41b6-815c-f53dc14edde8")
	const node = "2e98199c-4708-415c-bb8f-fd7322eb5a14"
	now := time.Date(2026, 11, 2, 9, 0, 0, int(seq), time.UTC)
	return &contract.SensorRecord{Format: contract.FormatSensorRecord, Kind: contract.SensorProcessExec,
		Identity:     contract.EvidenceIdentity{Installation: testInstallation, Target: layoutSensor.Target, Producer: layoutSensor.Producer, Epoch: layoutEpoch, Sequence: seq},
		Source:       contract.SensorSourceInfo{Collector: "tetragon", CollectorVersion: "v1.7.1", PolicyRevision: strings.Repeat("a", 64), NativeID: "n"},
		Scope:        contract.SensorScope{Cluster: cluster, NodeUID: node},
		Workload:     &contract.WorkloadRef{Attribution: contract.AttributionMetadata, Namespace: "e05-app-a", PodUID: "28d64e45-61d4-4593-b454-95b142203ce4"},
		Times:        contract.SensorTimes{OccurredAt: &now, OccurredClock: contract.ClockNodeRealtime, ObservedAt: now, SealedAt: now},
		Completeness: contract.Completeness{Status: contract.CompletenessComplete},
		Exec:         &contract.ProcessExec{Process: contract.ProcessRef{ExecID: "e", PID: 1, Binary: "/bin/true"}, Acquisition: contract.AcquireKernelEvent, Argv: []byte("x"), ArgvForm: contract.ArgvJoinedLossy}}
}

// rawRow returns a record's catalog row as stored.
func rawRow(t *testing.T, s *Store, id string) map[string]any {
	t.Helper()
	var row map[string]any
	s.View(func(tx *Tx) error {
		raw := tx.GetRaw(bucketRecords, id)
		if raw == nil {
			t.Fatalf("no row for %s", id)
		}
		return json.Unmarshal(raw, &row)
	})
	return row
}

func envelopeOf(t *testing.T, s *Store, id string) []byte {
	t.Helper()
	var plain []byte
	if err := s.View(func(tx *Tx) error {
		var err error
		plain, err = tx.RecordEnvelope(id)
		return err
	}); err != nil {
		t.Fatalf("envelope of %s: %v", id, err)
	}
	return plain
}

func noProblems(t *testing.T, s *Store) {
	t.Helper()
	s.View(func(tx *Tx) error {
		ps, err := tx.ValidateIndexes(16)
		if err != nil || len(ps) > 0 {
			t.Fatalf("index problems %v %v", ps, err)
		}
		return nil
	})
}

// demote rewrites records as schema 2 stored them (the sealed envelope
// inside the row) and marks the catalog schema 2, as an older binary
// left it.
func demote(t *testing.T, s *Store, ids ...string) {
	t.Helper()
	if err := s.Update(func(tx *Tx) error {
		for _, id := range ids {
			var e recordEntry
			if _, err := tx.Get(bucketRecords, id, &e); err != nil {
				return err
			}
			if e.Layout == layoutSplit {
				e.Envelope, e.Layout = append([]byte(nil), tx.GetRaw(bucketEnvelopes, id)...), layoutEmbedded
				if err := tx.Put(bucketRecords, id, e); err != nil {
					return err
				}
				if err := tx.Delete(bucketEnvelopes, id); err != nil {
					return err
				}
			}
		}
		for _, k := range []string{metaLayoutCompleted, metaLayoutCursor, metaLayoutCounts} {
			if err := tx.Delete(bucketMeta, k); err != nil {
				return err
			}
		}
		return tx.PutRaw(bucketMeta, "schema_version", []byte("2"))
	}); err != nil {
		t.Fatal(err)
	}
}

// TestNewRecordsKeepTheirEnvelopesApart: a new HTTP or sensor record's
// row holds no envelope; its sealed envelope is in bucketEnvelopes and
// reads verify as before.
func TestNewRecordsKeepTheirEnvelopesApart(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	ids := []string{stageAndCommit(t, s, 1, []byte("split body")).EvidenceID, commitSensor(t, s, 1)}
	for _, id := range ids {
		row := rawRow(t, s, id)
		if _, has := row["envelope"]; has || row["layout"] != float64(layoutSplit) {
			t.Fatalf("row of %s: layout %v, envelope present %v", id, row["layout"], row["envelope"] != nil)
		}
		s.View(func(tx *Tx) error {
			if len(tx.GetRaw(bucketEnvelopes, id)) == 0 {
				t.Fatalf("no sealed envelope for %s", id)
			}
			return nil
		})
		envelopeOf(t, s, id)
		if err := s.VerifyRecord(id); err != nil {
			t.Fatal(err)
		}
	}
	noProblems(t, s)
}

// recordingBackend records which buckets a transaction reads while on.
type recordingBackend struct {
	catalog.Backend
	mu    sync.Mutex
	on    bool
	reads map[string]int
	// failPut fails the next Put (or batch write) to this bucket once;
	// failAlways fails every one.
	failPut, failAlways string
}

func (r *recordingBackend) note(bucket string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.on {
		r.reads[bucket]++
	}
}

func (r *recordingBackend) record(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.on, r.reads = on, map[string]int{}
}

func (r *recordingBackend) failing(bucket string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if bucket != "" && r.failPut == bucket {
		r.failPut = ""
		return errors.New("injected write failure")
	}
	if bucket != "" && r.failAlways == bucket {
		return errors.New("injected persistent write failure")
	}
	return nil
}

func (r *recordingBackend) Update(ctx context.Context, fn func(catalog.Tx) error) error {
	return r.Backend.Update(ctx, func(tx catalog.Tx) error { return fn(&recordingTx{Tx: tx, r: r}) })
}

func (r *recordingBackend) View(ctx context.Context, fn func(catalog.Tx) error) error {
	return r.Backend.View(ctx, func(tx catalog.Tx) error { return fn(&recordingTx{Tx: tx, r: r}) })
}

type recordingTx struct {
	catalog.Tx
	r *recordingBackend
}

func (x *recordingTx) Get(bucket string, key []byte) ([]byte, error) {
	x.r.note(bucket)
	return x.Tx.Get(bucket, key)
}

func (x *recordingTx) Scan(bucket string, o catalog.ScanOptions, fn func(k, v []byte) error) error {
	x.r.note(bucket)
	return x.Tx.Scan(bucket, o, fn)
}

func (x *recordingTx) Put(bucket string, key, value []byte) error {
	if err := x.r.failing(bucket); err != nil {
		return err
	}
	return x.Tx.Put(bucket, key, value)
}

func (x *recordingTx) GetMany(bucket string, keys [][]byte) (map[string][]byte, error) {
	x.r.note(bucket)
	if br, ok := x.Tx.(catalog.BatchReader); ok {
		return br.GetMany(bucket, keys)
	}
	out := map[string][]byte{}
	for _, k := range keys {
		v, err := x.Tx.Get(bucket, k)
		if err != nil {
			return nil, err
		}
		if v != nil {
			out[string(k)] = v
		}
	}
	return out, nil
}

func (x *recordingTx) WriteBatch(b catalog.Batch) error {
	for _, bucket := range b.PutBuckets {
		if err := x.r.failing(bucket); err != nil {
			return err
		}
	}
	if bw, ok := x.Tx.(catalog.BatchWriter); ok {
		return bw.WriteBatch(b)
	}
	for i := range b.PutBuckets {
		if err := x.Tx.Put(b.PutBuckets[i], b.PutKeys[i], b.PutValues[i]); err != nil {
			return err
		}
	}
	for i := range b.DeleteBuckets {
		if err := x.Tx.Delete(b.DeleteBuckets[i], b.DeleteKeys[i]); err != nil {
			return err
		}
	}
	for i := range b.CounterBuckets {
		if err := x.Tx.SetCounter(b.CounterBuckets[i], b.CounterValues[i]); err != nil {
			return err
		}
	}
	return nil
}

// openRecording opens the store over a recording wrapper of its catalog.
func openRecording(t *testing.T, e env) (*Store, *recordingBackend) {
	t.Helper()
	db, err := e.backend()
	if err != nil {
		t.Fatal(err)
	}
	if db == nil {
		if db, err = boltcat.Open(filepath.Join(e.dir, "catalog.db")); err != nil {
			t.Fatal(err)
		}
	}
	r := &recordingBackend{Backend: db}
	s, err := Open(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, Catalog: r})
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	return s, r
}

// TestExpiryNeverReadsTheEnvelope: retention's selection reads and raw
// expiry of split records do not read bucketEnvelopes; the envelope is
// deleted by key with the tombstone, after a raw read returned the
// committed bytes.
func TestExpiryNeverReadsTheEnvelope(t *testing.T) {
	e := newEnv(t)
	s, r := openRecording(t, e)
	defer s.Close()
	ids := []string{stageAndCommit(t, s, 1, []byte("expiring body")).EvidenceID, commitSensor(t, s, 1), commitSensor(t, s, 2)}
	before := map[string][]byte{}
	for _, id := range ids {
		before[id] = envelopeOf(t, s, id)
	}
	r.record(true)
	if err := s.Update(func(tx *Tx) error {
		tx.PrefetchExpiry(ids, false)
		for _, id := range ids {
			if _, err := tx.RecordFacts(id); err != nil {
				return err
			}
			if _, err := tx.ExpireRaw(id, "retention_policy"); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	reads := r.reads
	r.mu.Unlock()
	r.record(false)
	if reads[bucketEnvelopes] != 0 {
		t.Fatalf("expiry read the envelope bucket %d times (reads %v)", reads[bucketEnvelopes], reads)
	}
	if reads[bucketRecords] == 0 {
		t.Fatalf("expiry read no record rows (reads %v): the recording is not wired", reads)
	}
	for _, id := range ids {
		s.View(func(tx *Tx) error {
			if tx.GetRaw(bucketEnvelopes, id) != nil {
				t.Fatalf("envelope of %s survived its expiry", id)
			}
			if f, _ := tx.RecordFacts(id); f.Tombstone == nil {
				t.Fatalf("no tombstone for %s", id)
			}
			if _, err := tx.RecordEnvelope(id); !errors.Is(err, ErrExpired) {
				t.Fatalf("read of expired %s: %v", id, err)
			}
			return nil
		})
		if len(before[id]) == 0 {
			t.Fatalf("no bytes read for %s before expiry", id)
		}
	}
	noProblems(t, s)
}

// TestSchemaTwoRecordsMigrateInBoundedSteps: a schema-2 catalog opens
// as schema 3; its rows read as they are, beside new split ones; the
// migration moves their envelopes in bounded steps that survive
// reopening, never resurrects an expired or evicted record's envelope,
// keeps every read byte-identical, records its completion once, and then
// does nothing.
func TestSchemaTwoRecordsMigrateInBoundedSteps(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	var ids []string
	for i := uint64(1); i <= 5; i++ {
		ids = append(ids, stageAndCommit(t, s, i, []byte("legacy body "+string(rune('a'+i)))).EvidenceID)
	}
	for i := uint64(1); i <= 4; i++ {
		ids = append(ids, commitSensor(t, s, i))
	}
	want := map[string][]byte{}
	for _, id := range ids {
		want[id] = envelopeOf(t, s, id)
	}
	demote(t, s, ids...)
	// Expired and evicted under schema 2: their rows hold no envelope.
	expired, evicted := ids[0], ids[5]
	if err := s.Update(func(tx *Tx) error { _, err := tx.ExpireRaw(expired, "retention_policy"); return err }); err != nil {
		t.Fatal(err)
	}
	if err := s.EvictLocal(evicted, func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s = e.open(t, nil)
	if s.Recovery().UpgradedFrom != 2 {
		t.Fatalf("upgraded from %d", s.Recovery().UpgradedFrom)
	}
	s.View(func(tx *Tx) error {
		if v := string(tx.GetRaw(bucketMeta, "schema_version")); v != fmt.Sprint(SchemaVersion) {
			t.Fatalf("schema %s", v)
		}
		return nil
	})
	local := map[string]bool{}
	for _, id := range ids {
		if id == expired || id == evicted {
			continue
		}
		local[id] = true
		if row := rawRow(t, s, id); row["envelope"] == nil {
			t.Fatalf("legacy row %s lost its envelope at open", id)
		}
		if got := envelopeOf(t, s, id); !bytes.Equal(got, want[id]) {
			t.Fatalf("legacy read of %s differs", id)
		}
	}
	newID := stageAndCommit(t, s, 6, []byte("after the upgrade")).EvidenceID
	if rawRow(t, s, newID)["layout"] != float64(layoutSplit) {
		t.Fatal("a record committed after the upgrade is not split")
	}
	noProblems(t, s)

	// Bounded steps: two envelopes at most, reopened between steps.
	budget := LayoutBudget{Records: 2, Bytes: 1 << 20, Scan: 3}
	steps, moved := 0, 0
	for {
		n, done, err := s.MigrateRecordLayout(budget)
		if err != nil {
			t.Fatal(err)
		}
		if n > budget.Records {
			t.Fatalf("a step moved %d envelopes, budget %d", n, budget.Records)
		}
		moved += n
		steps++
		if done {
			break
		}
		if steps > 50 {
			t.Fatal("the migration does not finish")
		}
		if steps%2 == 0 {
			s.Close()
			s = e.open(t, nil)
		}
	}
	defer s.Close()
	if moved != len(local) || steps < 3 {
		t.Fatalf("moved %d of %d local legacy envelopes in %d steps", moved, len(local), steps)
	}
	st, err := s.LayoutStatus()
	if err != nil || !st.Complete || st.Moved != uint64(len(local)) || st.CompletedAt == nil {
		t.Fatalf("status %+v %v", st, err)
	}
	for _, id := range ids {
		row := rawRow(t, s, id)
		switch {
		case local[id]:
			if row["envelope"] != nil || row["layout"] != float64(layoutSplit) {
				t.Fatalf("row %s not migrated: %v", id, row["layout"])
			}
			if got := envelopeOf(t, s, id); !bytes.Equal(got, want[id]) {
				t.Fatalf("migrated read of %s differs", id)
			}
		default:
			s.View(func(tx *Tx) error {
				if tx.GetRaw(bucketEnvelopes, id) != nil {
					t.Fatalf("migration resurrected the envelope of %s", id)
				}
				return nil
			})
		}
	}
	if _, _, err := s.RawRecord(expired); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired record read: %v", err)
	}
	if _, _, err := s.RawSensorRecord(evicted); err == nil {
		t.Fatal("evicted record read locally after migration")
	}
	noProblems(t, s)
	if n, done, err := s.MigrateRecordLayout(DefaultLayoutBudget); n != 0 || !done || err != nil {
		t.Fatalf("after completion: %d %v %v", n, done, err)
	}
}

// TestCompletedTombstonesMigrateAndValidate (QR2-01): the terminal row
// ordinary retention leaves (raw and derived expiry, no identity kept) is
// valid in a schema-2 catalog and after the upgrade, for HTTP and sensor
// records, mixed with live embedded rows: the migration completes around
// it, unchanged, and validation finds nothing. A row that only looks like
// one is still refused.
func TestCompletedTombstonesMigrateAndValidate(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	expire := func(ids ...string) {
		t.Helper()
		if err := s.Update(func(tx *Tx) error {
			for _, id := range ids {
				if _, err := tx.ExpireRaw(id, "retention_policy"); err != nil {
					return err
				}
				if err := tx.ExpireDerived(id, "retention_policy"); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	httpLive, httpGone := stageAndCommit(t, s, 1, []byte("live")).EvidenceID, stageAndCommit(t, s, 2, []byte("gone")).EvidenceID
	sensorLive, sensorGone := commitSensor(t, s, 1), commitSensor(t, s, 2)
	live := []string{httpLive, sensorLive}
	want := map[string][]byte{httpLive: envelopeOf(t, s, httpLive), sensorLive: envelopeOf(t, s, sensorLive)}
	// Expired under schema 3 (split rows), then the catalog as schema 2
	// left it, with a further pair expired as embedded rows.
	expire(httpGone, sensorGone)
	httpOld, sensorOld := stageAndCommit(t, s, 3, []byte("old")).EvidenceID, commitSensor(t, s, 3)
	demote(t, s, httpLive, sensorLive, httpOld, sensorOld)
	expire(httpOld, sensorOld)
	gone := []string{httpGone, sensorGone, httpOld, sensorOld}
	// Construct the legacy terminal representation explicitly: current
	// schema5 expiry preserves identity, whereas the older writers did not.
	if err := s.Update(func(tx *Tx) error {
		for _, id := range gone {
			var row recordEntry
			if _, err := tx.Get(bucketRecords, id, &row); err != nil {
				return err
			}
			row.Identity = contract.EvidenceIdentity{}
			if err := tx.Put(bucketRecords, id, row); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	tombs := map[string]map[string]any{}
	for _, id := range gone {
		row := rawRow(t, s, id)
		if row["identity"].(map[string]any)["sequence"] != float64(0) || row["derived_expired_at"] == nil {
			t.Fatalf("not a completed tombstone: %v", row)
		}
		tombs[id] = row
	}
	s.Close()

	s = e.open(t, nil)
	noProblems(t, s)
	httpNew := stageAndCommit(t, s, 4, []byte("after the upgrade")).EvidenceID
	expire(httpNew)
	gone = append(gone, httpNew)
	for {
		_, done, err := s.MigrateRecordLayout(LayoutBudget{Records: 1, Bytes: 1 << 20, Scan: 2})
		if err != nil {
			t.Fatalf("a completed tombstone blocks the migration: %v", err)
		}
		if done {
			break
		}
	}
	defer s.Close()
	noProblems(t, s)
	for _, id := range live {
		if row := rawRow(t, s, id); row["layout"] != float64(layoutSplit) || !bytes.Equal(envelopeOf(t, s, id), want[id]) {
			t.Fatalf("live row %s not migrated intact", id)
		}
	}
	for _, id := range gone {
		if _, _, err := s.RawRecord(id); !errors.Is(err, ErrExpired) {
			if _, _, err := s.RawSensorRecord(id); !errors.Is(err, ErrExpired) {
				t.Fatalf("tombstone %s reads: %v", id, err)
			}
		}
		if before, ok := tombs[id]; ok && fmt.Sprint(rawRow(t, s, id)) != fmt.Sprint(before) {
			t.Fatalf("the migration rewrote tombstone %s", id)
		}
	}

	// Only the terminal form is exempt from the identity checks.
	for name, corrupt := range map[string]func(*recordEntry){
		"tombstone holding an envelope": func(r *recordEntry) { r.Envelope = []byte("sealed") },
		"tombstone holding blobs":       func(r *recordEntry) { r.Blobs = []committedBlob{{Part: "request_body", BlobID: "b"}} },
		"tombstone without its target":  func(r *recordEntry) { r.Target = "" },
		"tombstone naming other evidence": func(r *recordEntry) {
			r.EvidenceID = httpLive
		},
	} {
		var row recordEntry
		s.View(func(tx *Tx) error { _, err := tx.Get(bucketRecords, httpGone, &row); return err })
		corrupt(&row)
		if err := checkEmbedded(httpGone, &row); !errors.Is(err, ErrInconsistentRecord) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestFailedMigrationStepLeavesNoTrace: a step whose transaction fails
// moves nothing and keeps its cursor; the next step redoes it.
func TestFailedMigrationStepLeavesNoTrace(t *testing.T) {
	e := newEnv(t)
	s, r := openRecording(t, e)
	var ids []string
	for i := uint64(1); i <= 3; i++ {
		ids = append(ids, stageAndCommit(t, s, i, []byte("step body")).EvidenceID)
	}
	demote(t, s, ids...)
	s.Close()
	s, r = openRecording(t, e)
	defer s.Close()
	r.mu.Lock()
	r.failPut = bucketEnvelopes
	r.mu.Unlock()
	if _, _, err := s.MigrateRecordLayout(DefaultLayoutBudget); err == nil {
		t.Fatal("the injected failure did not fail the step")
	}
	st, _ := s.LayoutStatus()
	if st.Moved != 0 || st.Cursor != "" || st.Complete {
		t.Fatalf("a failed step left state: %+v", st)
	}
	for _, id := range ids {
		if rawRow(t, s, id)["envelope"] == nil {
			t.Fatalf("a failed step moved %s", id)
		}
	}
	if n, done, err := s.MigrateRecordLayout(DefaultLayoutBudget); n != 3 || !done || err != nil {
		t.Fatalf("retry: %d %v %v", n, done, err)
	}
	noProblems(t, s)
}

// TestUnknownRecordLayoutIsNamed: a row of a layout this binary does not
// know fails its reads and the migration by name, and the migration
// records no completion.
func TestUnknownRecordLayoutIsNamed(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	id := stageAndCommit(t, s, 1, []byte("future")).EvidenceID
	s.Update(func(tx *Tx) error {
		var en recordEntry
		tx.Get(bucketRecords, id, &en)
		en.Layout = 7
		return tx.Put(bucketRecords, id, en)
	})
	if _, _, err := s.RawRecord(id); !errors.Is(err, ErrUnknownRecordLayout) {
		t.Fatalf("read: %v", err)
	}
	if _, _, err := s.MigrateRecordLayout(DefaultLayoutBudget); !errors.Is(err, ErrUnknownRecordLayout) {
		t.Fatalf("migration: %v", err)
	}
	if st, _ := s.LayoutStatus(); st.Complete {
		t.Fatal("completion recorded past an unknown layout")
	}
	s.View(func(tx *Tx) error {
		ps, _ := tx.ValidateIndexes(16)
		if len(ps) == 0 || !strings.Contains(ps[0].Detail, "unknown record layout") {
			t.Fatalf("problems %v", ps)
		}
		return nil
	})
}

// TestNewerCatalogSchemaIsRefused: a catalog written by a newer binary is
// refused at open, as a schema-2 binary refuses a schema-3 catalog.
func TestNewerCatalogSchemaIsRefused(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	future := fmt.Sprint(SchemaVersion + 1)
	s.Update(func(tx *Tx) error { return tx.PutRaw(bucketMeta, "schema_version", []byte(future)) })
	s.Close()
	if s, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation}); err == nil || !strings.Contains(err.Error(), "unsupported catalog schema version "+future) {
		if s != nil {
			s.Close()
		}
		t.Fatalf("open of a newer catalog: %v", err)
	}
}

// TestRollbackTakesTheEnvelopeWithTheRow: a savepoint rollback (a
// rejected grouped call) undoes a split record's row and envelope
// together.
func TestRollbackTakesTheEnvelopeWithTheRow(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	const id = "ev1_00000000000000000000000000000001"
	if err := s.Update(func(tx *Tx) error {
		sp := tx.Savepoint()
		if err := tx.putRecord(recordEntry{EvidenceID: id, Target: "demo-web"}, []byte("sealed")); err != nil {
			return err
		}
		tx.RollbackTo(sp)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s.View(func(tx *Tx) error {
		if tx.GetRaw(bucketRecords, id) != nil || tx.GetRaw(bucketEnvelopes, id) != nil {
			t.Fatal("rollback left the row or its envelope")
		}
		return nil
	})
}

// TestMigrationRefusesInconsistentRowsWhole (QR1-01): an embedded row
// whose identity, state or destination disagrees with its key stops the
// step with ErrInconsistentRecord before anything is written; the step's
// other rows, its cursor and its counts are unchanged, and the row is
// reported by ValidateIndexes.
func TestMigrationRefusesInconsistentRowsWhole(t *testing.T) {
	cases := map[string]func(tx *Tx, id string) error{
		"identity derives another ID": func(tx *Tx, id string) error {
			var e recordEntry
			tx.Get(bucketRecords, id, &e)
			e.Identity.Sequence++
			return tx.Put(bucketRecords, id, e)
		},
		"local row without its envelope": func(tx *Tx, id string) error {
			var e recordEntry
			tx.Get(bucketRecords, id, &e)
			e.Envelope = nil
			return tx.Put(bucketRecords, id, e)
		},
		"expired row with an envelope": func(tx *Tx, id string) error {
			var e recordEntry
			tx.Get(bucketRecords, id, &e)
			now := time.Now()
			e.ExpiredAt = &now
			return tx.Put(bucketRecords, id, e)
		},
		"destination already taken": func(tx *Tx, id string) error {
			return tx.PutRaw(bucketEnvelopes, id, []byte("someone else's bytes"))
		},
	}
	for name, corrupt := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			s := e.open(t, nil)
			defer s.Close()
			var ids []string
			for i := uint64(1); i <= 3; i++ {
				ids = append(ids, stageAndCommit(t, s, i, []byte("consistency body")).EvidenceID)
			}
			demote(t, s, ids...)
			bad := ids[1]
			if err := s.Update(func(tx *Tx) error { return corrupt(tx, bad) }); err != nil {
				t.Fatal(err)
			}
			before := map[string][]byte{}
			s.View(func(tx *Tx) error {
				for _, id := range ids {
					before[id] = append([]byte(nil), tx.GetRaw(bucketRecords, id)...)
				}
				return nil
			})
			moved, done, err := s.MigrateRecordLayout(DefaultLayoutBudget)
			if !errors.Is(err, ErrInconsistentRecord) || !errors.Is(err, ErrIntegrity) || moved != 0 || done {
				t.Fatalf("step: moved %d done %v err %v", moved, done, err)
			}
			st, _ := s.LayoutStatus()
			if st.Moved != 0 || st.Cursor != "" || st.Complete {
				t.Fatalf("a refused step left state %+v", st)
			}
			s.View(func(tx *Tx) error {
				for _, id := range ids {
					if !bytes.Equal(before[id], tx.GetRaw(bucketRecords, id)) {
						t.Fatalf("a refused step changed %s", id)
					}
				}
				ps, _ := tx.ValidateIndexes(16)
				if len(ps) == 0 {
					t.Fatal("ValidateIndexes does not report the inconsistent row")
				}
				return nil
			})
		})
	}
}

// TestLayoutWorkerRetriesAFailedFinalStep (QR1-02): the platform's worker
// meets a failed final step, is not told the migration is complete,
// retries by itself (no restart, no second caller) and completes.
func TestLayoutWorkerRetriesAFailedFinalStep(t *testing.T) {
	e := newEnv(t)
	s, r := openRecording(t, e)
	defer s.Close()
	id := stageAndCommit(t, s, 1, []byte("worker body")).EvidenceID
	demote(t, s, id)
	r.mu.Lock()
	r.failPut = bucketEnvelopes
	r.mu.Unlock()
	w := DefaultLayoutWorker()
	w.RetryMin, w.Gap = 10*time.Millisecond, time.Millisecond
	failures := 0
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	w.Run(ctx, s, func(string, ...any) { failures++ })
	st, err := s.LayoutStatus()
	if err != nil || !st.Complete || st.Moved != 1 || failures != 1 || !w.State().Done || w.State().Failures != 0 {
		t.Fatalf("status %+v %v; worker %+v after %d failures", st, err, w.State(), failures)
	}
	if rawRow(t, s, id)["layout"] != float64(layoutSplit) {
		t.Fatal("the retried step did not move the envelope")
	}
}

// TestLayoutWorkerReportsPersistentFailure: a step that keeps failing
// is retried with growing waits and its failure stays visible (consecutive
// count, last error, since when) until it succeeds; it never completes.
func TestLayoutWorkerReportsPersistentFailure(t *testing.T) {
	e := newEnv(t)
	s, r := openRecording(t, e)
	defer s.Close()
	demote(t, s, stageAndCommit(t, s, 1, []byte("stuck body")).EvidenceID)
	r.mu.Lock()
	r.failAlways = bucketEnvelopes
	r.mu.Unlock()
	w := DefaultLayoutWorker()
	w.RetryMin, w.RetryMax = time.Millisecond, 4*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx, s, nil); close(done) }()
	deadline := time.Now().Add(20 * time.Second)
	for w.State().Failures < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	st := w.State()
	cancel()
	<-done
	if st.Failures < 3 || st.LastError == "" || st.FailingFrom.IsZero() || st.Done || !st.Running {
		t.Fatalf("worker state %+v", st)
	}
	if w.State().Running {
		t.Fatal("the worker still runs after its context ended")
	}
	if ls, _ := s.LayoutStatus(); ls.Complete || ls.Moved != 0 {
		t.Fatalf("a failing migration recorded progress: %+v", ls)
	}
}

// TestLayoutBudgetRules: budgets need a record, a byte and a row; a step
// adds envelopes while its bytes stay within the budget, and an envelope
// larger than the budget moves alone in a step of its own.
func TestLayoutBudgetRules(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	for _, b := range []LayoutBudget{{}, {Records: 1, Bytes: 1}, {Records: 1, Scan: 1}, {Bytes: 1, Scan: 1}} {
		if _, err := s.MigrateRecordLayoutStep(b); err == nil {
			t.Fatalf("budget %+v accepted", b)
		}
	}
	var ids []string
	for i := uint64(1); i <= 4; i++ {
		ids = append(ids, stageAndCommit(t, s, i, []byte("budget body")).EvidenceID)
	}
	demote(t, s, ids...)
	var size int
	s.View(func(tx *Tx) error {
		var en recordEntry
		tx.Get(bucketRecords, ids[0], &en)
		size = len(en.Envelope)
		return nil
	})
	// Room for two envelopes: each step moves two.
	st, err := s.MigrateRecordLayoutStep(LayoutBudget{Records: 10, Bytes: 2*size + size/2, Scan: 100})
	if err != nil || st.Moved != 2 || st.Bytes > 2*size+size/2 || st.Complete || st.Hold <= 0 {
		t.Fatalf("two-envelope step %+v %v (envelope %d B)", st, err, size)
	}
	// A budget smaller than one envelope: it moves alone.
	st, err = s.MigrateRecordLayoutStep(LayoutBudget{Records: 10, Bytes: 1, Scan: 100})
	if err != nil || st.Moved != 1 || st.Bytes != size {
		t.Fatalf("oversized step %+v %v", st, err)
	}
}

// TestLayoutWorkerShrinksSlowSteps: steps holding the writer longer than
// the worker's target halve its budget.
func TestLayoutWorkerShrinksSlowSteps(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	var ids []string
	for i := uint64(1); i <= 6; i++ {
		ids = append(ids, stageAndCommit(t, s, i, []byte("slow body")).EvidenceID)
	}
	demote(t, s, ids...)
	w := DefaultLayoutWorker()
	w.Budget, w.Hold, w.Gap = LayoutBudget{Records: 4, Bytes: 1 << 20, Scan: 2}, time.Nanosecond, time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	w.Run(ctx, s, nil)
	if st := w.State(); !st.Done || st.Budget.Records != 1 || st.MaxHold <= 0 {
		t.Fatalf("worker state %+v", st)
	}
}

// TestLayoutWorkerShrinksMetadataOnlySteps (QR2-01): steps over rows with
// nothing to move (completed tombstones here) cost by the rows they pass,
// so the scan bound halves too when such steps exceed the hold target.
func TestLayoutWorkerShrinksMetadataOnlySteps(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	var ids []string
	for i := uint64(1); i <= 12; i++ {
		ids = append(ids, commitSensor(t, s, i))
	}
	if err := s.Update(func(tx *Tx) error {
		for _, id := range ids {
			if _, err := tx.ExpireRaw(id, "retention_policy"); err != nil {
				return err
			}
			if err := tx.ExpireDerived(id, "retention_policy"); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	demote(t, s)
	w := DefaultLayoutWorker()
	w.Budget, w.Hold, w.Gap = LayoutBudget{Records: 4, Bytes: 1 << 20, Scan: 4}, time.Nanosecond, time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	w.Run(ctx, s, nil)
	if st := w.State(); !st.Done || st.Budget.Scan != 1 || st.Failures != 0 {
		t.Fatalf("worker state %+v", st)
	}
}
