package spool

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/seal"
)

func openSpool(t *testing.T, dir string, max int64) *Spool {
	t.Helper()
	keyFile := filepath.Join(filepath.Dir(dir), "spool.key")
	if _, err := os.Stat(keyFile); err != nil {
		if _, err := seal.GenerateKeyFile(keyFile, "sensor-spool"); err != nil {
			t.Fatal(err)
		}
	}
	s, err := Open(Options{Dir: dir, KeyFile: keyFile, Installation: "inst", Producers: map[string]string{"shop": "sns-node1", "blog": "sns-node1"}, MaxBytes: max})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func exec(target string, argv string) *contract.SensorRecord {
	now := time.Now().UTC()
	return &contract.SensorRecord{
		Identity:     contract.EvidenceIdentity{Target: target},
		Kind:         contract.SensorProcessExec,
		Source:       contract.SensorSourceInfo{Collector: "tetragon", CollectorVersion: "v1.7.1", PolicyRevision: strings.Repeat("a", 64), NativeID: "x:exec"},
		Scope:        contract.SensorScope{Cluster: contract.ClusterIncarnation("ca", "9d2643e6-2801-41b6-815c-f53dc14edde8"), NodeUID: "2e98199c-4708-415c-bb8f-fd7322eb5a14"},
		Workload:     &contract.WorkloadRef{Attribution: contract.AttributionUnresolved, Reason: "container_unknown"},
		Times:        contract.SensorTimes{OccurredClock: contract.ClockUnknown, ObservedAt: now},
		Completeness: contract.Completeness{Status: contract.CompletenessComplete},
		Exec:         &contract.ProcessExec{Process: contract.ProcessRef{ExecID: "e1", PID: 1}, Acquisition: contract.AcquireKernelEvent, Argv: []byte(argv), ArgvForm: contract.ArgvJoinedLossy},
	}
}

func TestCommitAssignsSequencesAndCursorsAtomically(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openSpool(t, dir, 0)
	ids, err := s.Commit([]*contract.SensorRecord{exec("shop", "a"), exec("blog", "b"), exec("shop", "c")}, map[string][]byte{"tetragon": []byte(`{"offset":42}`)})
	if err != nil {
		t.Fatal(err)
	}
	if ids[0].Sequence != 1 || ids[2].Sequence != 2 || ids[1].Sequence != 1 || ids[0].Producer != "sns-node1" || ids[0].Epoch == ids[1].Epoch {
		t.Fatalf("identities %+v", ids)
	}
	epoch := s.Epoch("shop")
	s.Close()
	// Reopen: epochs, sequences and the cursor survive.
	s = openSpool(t, dir, 0)
	defer s.Close()
	if s.Epoch("shop") != epoch || string(s.Cursor("tetragon")) != `{"offset":42}` {
		t.Fatal("state did not survive reopening")
	}
	more, _ := s.Commit([]*contract.SensorRecord{exec("shop", "d")}, nil)
	if more[0].Sequence != 3 {
		t.Fatalf("sequence after reopen %d", more[0].Sequence)
	}
	p, err := s.PendingWindow("shop", 10, 1<<20)
	if err != nil || len(p) != 3 {
		t.Fatalf("pending %d %v", len(p), err)
	}
	var rec contract.SensorRecord
	json.Unmarshal(p[1].Record, &rec)
	if string(rec.Exec.Argv) != "c" || rec.Identity.EvidenceID() != ids[2].EvidenceID() {
		t.Fatal("pending record does not match")
	}
	if err := s.MarkDelivered("shop", []uint64{1, 2}); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.PendingWindow("shop", 10, 1<<20); len(p) != 1 || p[0].Seq != 3 {
		t.Fatalf("after delivery %+v", p)
	}
}

func TestSpoolIsEncryptedAtRest(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openSpool(t, dir, 0)
	if _, err := s.Commit([]*contract.SensorRecord{exec("shop", "--password=SENTINEL-3f9a")}, nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	raw, err := os.ReadFile(filepath.Join(dir, "spool.db"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("SENTINEL-3f9a")) {
		t.Fatal("a sensitive argument is in the spool file in plaintext")
	}
}

func TestQuotaRefusesWithoutPartialWrites(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openSpool(t, dir, 3200)
	defer s.Close()
	if _, err := s.Commit([]*contract.SensorRecord{exec("shop", strings.Repeat("x", 600))}, nil); err != nil {
		t.Fatal(err)
	}
	_, err := s.Commit([]*contract.SensorRecord{exec("shop", strings.Repeat("y", 600)), exec("shop", "z")}, map[string][]byte{"c": []byte("1")})
	if !errors.Is(err, ErrFull) {
		t.Fatalf("over quota: %v", err)
	}
	if p, _ := s.PendingWindow("shop", 10, 1<<20); len(p) != 1 || s.Cursor("c") != nil {
		t.Fatal("a refused commit wrote something")
	}
	// The quota now includes metadata/cursors too. Reclaim acknowledged
	// evidence before retrying; rejection itself must not consume a sequence.
	if err := s.MarkDelivered("shop", []uint64{1}); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.Commit([]*contract.SensorRecord{exec("shop", "small")}, nil); err != nil || ids[0].Sequence != 2 {
		t.Fatalf("sequence after a refused commit: %v %v", ids, err)
	}
}

func TestInvalidRecordFailsTheWholeCommit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openSpool(t, dir, 0)
	defer s.Close()
	bad := exec("shop", "a")
	bad.Scope.NodeUID = ""
	if _, err := s.Commit([]*contract.SensorRecord{exec("shop", "ok"), bad}, nil); err == nil {
		t.Fatal("an invalid record was sealed")
	}
	if ids, _ := s.Commit([]*contract.SensorRecord{exec("shop", "ok")}, nil); ids[0].Sequence != 1 {
		t.Fatalf("a failed commit consumed sequences: %d", ids[0].Sequence)
	}
}

func TestPendingEventsCommitWithTheCursorAndResolve(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openSpool(t, dir, 0)
	if _, err := s.CommitChanges(nil, Changes{Cursors: map[string][]byte{"tetragon": []byte("7")}, PendingAdd: map[string][]byte{"0001": []byte(`{"secret":"SENTINEL-77"}`)}}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	raw, _ := os.ReadFile(filepath.Join(dir, "spool.db"))
	if bytes.Contains(raw, []byte("SENTINEL-77")) {
		t.Fatal("a pending event is stored in plaintext")
	}
	s = openSpool(t, dir, 0)
	defer s.Close()
	ev, keys, err := s.PendingEvents(10)
	if err != nil || len(keys) != 1 || string(ev["0001"]) != `{"secret":"SENTINEL-77"}` {
		t.Fatalf("pending after reopen: %v %v", keys, err)
	}
	used := s.Stats().UsedBytes
	if _, err := s.CommitChanges([]*contract.SensorRecord{exec("shop", "resolved")}, Changes{PendingResolve: []string{"0001"}}); err != nil {
		t.Fatal(err)
	}
	if _, keys, _ := s.PendingEvents(10); len(keys) != 0 {
		t.Fatal("a resolved pending event remained")
	}
	if s.Stats().UsedBytes <= 0 || s.Stats().UsedBytes == used {
		t.Fatal("byte accounting did not follow the resolution")
	}
}

// Derived records (a log record citing its fragments) are sealed in the
// fragments' transaction, after them, with cursors naming their
// identities; a failing derivation writes nothing.
func TestDerivedRecordsCommitWithTheirSources(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openSpool(t, dir, 0)
	defer s.Close()
	derive := func(ids []contract.EvidenceIdentity) ([]*contract.SensorRecord, map[string][]byte, error) {
		d := exec("shop", ids[0].EvidenceID()+"+"+ids[1].EvidenceID())
		return []*contract.SensorRecord{d}, map[string][]byte{"cri": []byte(ids[1].EvidenceID())}, nil
	}
	ids, err := s.CommitChanges([]*contract.SensorRecord{exec("shop", "p"), exec("shop", "f")}, Changes{Cursors: map[string][]byte{"cri": []byte("before"), "other": []byte("kept")}, Derive: derive})
	if err != nil || len(ids) != 2 {
		t.Fatalf("commit %v %v", ids, err)
	}
	p, _ := s.PendingWindow("shop", 10, 1<<20)
	var d contract.SensorRecord
	json.Unmarshal(p[2].Record, &d)
	if len(p) != 3 || d.Identity.Sequence != 3 || string(d.Exec.Argv) != ids[0].EvidenceID()+"+"+ids[1].EvidenceID() {
		t.Fatalf("derived record %d %+v", len(p), d.Identity)
	}
	if string(s.Cursor("cri")) != ids[1].EvidenceID() || string(s.Cursor("other")) != "kept" {
		t.Fatalf("cursors %q %q", s.Cursor("cri"), s.Cursor("other"))
	}
	fail := func([]contract.EvidenceIdentity) ([]*contract.SensorRecord, map[string][]byte, error) {
		return nil, nil, errors.New("no")
	}
	if _, err := s.CommitChanges([]*contract.SensorRecord{exec("shop", "x")}, Changes{Cursors: map[string][]byte{"cri": []byte("after")}, Derive: fail}); err == nil {
		t.Fatal("a failing derivation committed")
	}
	if p, _ := s.PendingWindow("shop", 10, 1<<20); len(p) != 3 || string(s.Cursor("cri")) != ids[1].EvidenceID() {
		t.Fatal("a failing derivation wrote records or cursors")
	}
	if more, _ := s.Commit([]*contract.SensorRecord{exec("shop", "y")}, nil); more[0].Sequence != 4 {
		t.Fatalf("sequence after a failed derivation: %d", more[0].Sequence)
	}
}

func openWith(t *testing.T, dir string, producers map[string]string) *Spool {
	t.Helper()
	keyFile := filepath.Join(filepath.Dir(dir), "spool.key")
	if _, err := os.Stat(keyFile); err != nil {
		if _, err := seal.GenerateKeyFile(keyFile, "sensor-spool"); err != nil {
			t.Fatal(err)
		}
	}
	s, err := Open(Options{Dir: dir, KeyFile: keyFile, Installation: "inst", Producers: producers})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A target whose producer changed (its planes changed, or a reinstall)
// cannot deliver records sealed under the old producer: Open settles them
// out of the outbox with counts per plane, and the new producer starts its
// own epoch at sequence 1; other targets are untouched.
func TestOpenSettlesRecordsOfAPreviousProducer(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := openWith(t, dir, map[string]string{"shop": "sn-old", "blog": "sn-blog"})
	if _, err := s.Commit([]*contract.SensorRecord{exec("shop", "a"), exec("shop", "b"), exec("blog", "c")}, nil); err != nil {
		t.Fatal(err)
	}
	oldEpoch := s.Epoch("shop")
	s.Close()

	s = openWith(t, dir, map[string]string{"shop": "sn-new", "blog": "sn-blog"})
	defer s.Close()
	got := s.Settled()
	if len(got) != 1 || got["shop"].Producer != "sn-old" || got["shop"].ByPlane[contract.PlaneProcess] != 2 || got["shop"].Total() != 2 {
		t.Fatalf("settled %+v", got)
	}
	if p, _ := s.PendingWindow("shop", 10, 1<<20); len(p) != 0 {
		t.Fatalf("records of the old producer still pending: %d", len(p))
	}
	if p, _ := s.PendingWindow("blog", 10, 1<<20); len(p) != 1 {
		t.Fatalf("another target's records were touched: %d", len(p))
	}
	ids, err := s.Commit([]*contract.SensorRecord{exec("shop", "d")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ids[0].Producer != "sn-new" || ids[0].Sequence != 1 || ids[0].Epoch == oldEpoch {
		t.Fatalf("the new producer did not start its own epoch: %+v", ids[0])
	}
	if st := s.Stats(); st.Quarantined != 2 || st.Rejected != 0 || st.Notices != 1 {
		t.Fatalf("settled records not accounted: %+v", st)
	}
}

// A spool written before the producer was recorded is judged by its
// oldest pending record: the same producer keeps its epoch, another is
// settled.
func TestOpenJudgesUnrecordedProducerByItsRecords(t *testing.T) {
	for _, tc := range []struct {
		producer string
		settled  bool
	}{{"sn-a", false}, {"sn-b", true}} {
		dir := filepath.Join(t.TempDir(), "spool")
		s := openWith(t, dir, map[string]string{"shop": "sn-a"})
		if _, err := s.Commit([]*contract.SensorRecord{exec("shop", "a")}, nil); err != nil {
			t.Fatal(err)
		}
		epoch := s.Epoch("shop")
		// As written by an agent that did not record the producer.
		s.mu.Lock()
		s.meta.Targets["shop"].Producer = ""
		err := s.db.Update(s.putMeta)
		s.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		s = openWith(t, dir, map[string]string{"shop": tc.producer})
		pending, _ := s.PendingWindow("shop", 10, 1<<20)
		if _, settled := s.Settled()["shop"]; settled != tc.settled || (s.Epoch("shop") == epoch) == tc.settled || (len(pending) == 0) != tc.settled {
			t.Fatalf("producer %s: settled %v, epoch kept %v, pending %d", tc.producer, settled, s.Epoch("shop") == epoch, len(pending))
		}
		s.Close()
	}
}
