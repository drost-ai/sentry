package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/seal"
)

const testInstallation = "local-test"

var binding = ProducerBinding{Principal: "pr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Target: "demo-web", Producer: "gw-1"}

// env is one store's state. With SENTRY_TEST_CATALOG=postgresql the
// catalog is a fresh database on the test process's real PostgreSQL server
// (runtimeDSN); the blob directory is still dir/blobs.
type env struct {
	dir        string
	keyFile    string
	runtimeDSN string
}

const pgSchema = "sentry_store"

func newEnv(t *testing.T) env {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(root, "platform.key")
	if _, err := seal.GenerateKeyFile(keyFile, "test"); err != nil {
		t.Fatal(err)
	}
	e := env{dir: dir, keyFile: keyFile}
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
		db := pgtest.Shared(t).NewDatabase(t)
		if _, err := pgcat.Migrate(context.Background(), pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: pgSchema, RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
		e.runtimeDSN = db.RuntimeDSN
	}
	return e
}

func (e env) backend() (catalog.Backend, error) {
	if e.runtimeDSN == "" {
		return nil, nil
	}
	lanes := 0
	if os.Getenv("SENTRY_TEST_WRITER_LANES") == "3" {
		lanes = 3
	}
	return pgcat.Open(context.Background(), pgcat.Options{DSN: e.runtimeDSN, Schema: pgSchema, AllowInsecureLocal: true, ExperimentalWriterLanes: lanes, ExperimentalIngestPriority: os.Getenv("SENTRY_TEST_INGEST_PRIORITY") == "1" && lanes != 3})
}

func (e env) tryOpen(o Options) (*Store, error) {
	db, err := e.backend()
	if err != nil {
		return nil, err
	}
	o.Catalog = db
	s, err := Open(o)
	if err != nil && db != nil {
		db.Close()
	}
	return s, err
}

func (e env) open(t *testing.T, faults *Faults) *Store {
	t.Helper()
	s, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, Faults: faults})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (e env) postgres() bool { return e.runtimeDSN != "" }

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func makeRecord(epoch string, seq uint64, uri string, headers map[string][]string, req, resp []byte) *contract.ProducerRecord {
	now := time.Date(2026, 10, 24, 20, 0, 0, int(seq), time.UTC)
	body := func(b []byte, part string) contract.BodyAccounting {
		acct := contract.BodyAccounting{Declared: int64(len(b)), Received: int64(len(b)), Forwarded: int64(len(b)), Retained: int64(len(b)), Complete: true, Termination: contract.TermEOF}
		if len(b) == 0 {
			acct.Termination = contract.TermNoBody
			return acct
		}
		acct.SHA256 = digest(b)
		acct.Part = part
		return acct
	}
	rec := &contract.ProducerRecord{
		Format:        contract.FormatProducerRecord,
		Identity:      contract.EvidenceIdentity{Installation: testInstallation, Target: binding.Target, Producer: binding.Producer, Epoch: epoch, Sequence: seq},
		Kind:          contract.KindHTTPTransaction,
		CapturePolicy: contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: contract.CaptureAvailabilityPreferred, Digest: strings.Repeat("0", 64)},
		ObservedAt:    now, CompletedAt: now.Add(time.Millisecond), SealedAt: now.Add(2 * time.Millisecond),
		Completeness: contract.Completeness{Status: contract.CompletenessComplete},
		HTTP: &contract.HTTPTransaction{
			Connection:     contract.Connection{PeerIP: "192.0.2.10", PeerAddress: "192.0.2.10:5000"},
			ClientIdentity: contract.ClientIdentity{Method: "direct", TrustRule: "direct-edge-v1", IP: "192.0.2.10"},
			Request:        contract.HTTPRequest{Method: "POST", RequestURI: uri, Headers: headers, Body: body(req, contract.PartRequestBody)},
			Response:       contract.HTTPResponse{Status: 200, Origin: contract.OriginUpstream, Body: body(resp, contract.PartResponseBody)},
		},
		Blobs: []contract.BlobRef{},
	}
	if len(req) > 0 {
		rec.Blobs = append(rec.Blobs, contract.BlobRef{Part: contract.PartRequestBody, SHA256: digest(req), Size: int64(len(req))})
	}
	if len(resp) > 0 {
		rec.Blobs = append(rec.Blobs, contract.BlobRef{Part: contract.PartResponseBody, SHA256: digest(resp), Size: int64(len(resp))})
	}
	return rec
}

func project(_ *Tx, rec *contract.ProducerRecord, _ string) (contract.Observation, error) {
	return contract.Observation{HTTP: &contract.HTTPSummary{Method: rec.HTTP.Request.Method, Status: rec.HTTP.Response.Status}}, nil
}

func stageAll(t *testing.T, s *Store, rec *contract.ProducerRecord, req, resp []byte) {
	t.Helper()
	for part, data := range map[string][]byte{contract.PartRequestBody: req, contract.PartResponseBody: resp} {
		if len(data) == 0 {
			continue
		}
		if _, err := s.StageBlob(binding, rec.Identity.Epoch, rec.Identity.Sequence, part, digest(data), bytes.NewReader(data)); err != nil {
			t.Fatalf("stage %s: %v", part, err)
		}
	}
}

func countEvents(t *testing.T, s *Store) int {
	t.Helper()
	events, _, _, _, err := s.ReadEvents(0, 10000, 10000, nil)
	if err != nil {
		t.Fatal(err)
	}
	return len(events)
}

func TestStageCommitAndVerifiedRead(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	epoch := contract.NewEpoch()
	if _, err := s.RegisterEpoch(binding, epoch); err != nil {
		t.Fatal(err)
	}
	req, resp := []byte("request-bytes\x00\xff"), []byte(`{"ok":true}`)
	rec := makeRecord(epoch, 1, "/upload", map[string][]string{"Content-Type": {"application/octet-stream"}}, req, resp)
	stageAll(t, s, rec, req, resp)
	receipt, err := s.CommitRecord(binding, rec, project)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Duplicate || receipt.Archive != contract.ArchiveLocalOnly || receipt.JournalSeq != 1 || receipt.EvidenceID != rec.Identity.EvidenceID() {
		t.Fatalf("receipt = %+v", receipt)
	}
	obs, found, err := s.Observation(receipt.EvidenceID)
	if err != nil || !found {
		t.Fatalf("observation missing: %v", err)
	}
	if obs.Durability.State != contract.DurabilityLocalDurable || obs.Durability.Archive != contract.ArchiveLocalOnly || obs.Durability.LocalDurable == nil || obs.JournalSeq != 1 {
		t.Fatalf("durability = %+v", obs.Durability)
	}
	raw, _, err := s.RawRecord(receipt.EvidenceID)
	if err != nil || raw.HTTP.Request.RequestURI != "/upload" {
		t.Fatalf("raw record: %v", err)
	}
	for part, want := range map[string][]byte{contract.PartRequestBody: req, contract.PartResponseBody: resp} {
		body, err := s.OpenBody(receipt.EvidenceID, part)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(body)
		body.Close()
		if err != nil || !bytes.Equal(got, want) || !body.Verified() {
			t.Fatalf("%s body mismatch: %v", part, err)
		}
	}
	if err := s.VerifyRecord(receipt.EvidenceID); err != nil {
		t.Fatal(err)
	}
	events, _, head, _, _ := s.ReadEvents(0, 10, 10, nil)
	if len(events) != 1 || head != 1 || events[0].Type != contract.EventObservationRecorded || events[0].Subject.ID != receipt.EvidenceID {
		t.Fatalf("events = %+v", events)
	}
	state, _ := s.ProducerState(binding)
	if len(state.Epochs) != 1 || state.Epochs[0].LastSequence != 1 || state.Epochs[0].CommittedCount != 1 {
		t.Fatalf("producer state = %+v", state)
	}
}

func TestCommitIdempotencyAndConflicts(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	epoch := contract.NewEpoch()
	s.RegisterEpoch(binding, epoch)
	req := []byte("payload")
	rec := makeRecord(epoch, 1, "/a", nil, req, nil)
	stageAll(t, s, rec, req, nil)
	first, err := s.CommitRecord(binding, rec, project)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.CommitRecord(binding, rec, project)
	if err != nil || !again.Duplicate || again.EvidenceID != first.EvidenceID || again.JournalSeq != first.JournalSeq {
		t.Fatalf("duplicate commit: %+v %v", again, err)
	}
	if n := countEvents(t, s); n != 1 {
		t.Fatalf("duplicate commit produced %d events", n)
	}
	// Re-staging identical content after commit is idempotent.
	r, err := s.StageBlob(binding, epoch, 1, contract.PartRequestBody, digest(req), bytes.NewReader(req))
	if err != nil || !r.Existing {
		t.Fatalf("restage identical: %+v %v", r, err)
	}
	// Different content for the same identity is rejected at both layers.
	var apiErr *contract.APIError
	if _, err := s.StageBlob(binding, epoch, 1, contract.PartRequestBody, digest([]byte("other")), strings.NewReader("other")); !errors.As(err, &apiErr) || apiErr.Code != contract.ErrIdentityConflict {
		t.Fatalf("conflicting blob: %v", err)
	}
	changed := makeRecord(epoch, 1, "/b", nil, req, nil)
	if _, err := s.CommitRecord(binding, changed, project); !errors.As(err, &apiErr) || apiErr.Code != contract.ErrIdentityConflict {
		t.Fatalf("conflicting record: %v", err)
	}
	// Records need their blobs staged, a registered epoch and a matching binding.
	missing := makeRecord(epoch, 2, "/c", nil, []byte("unstaged"), nil)
	if _, err := s.CommitRecord(binding, missing, project); !errors.As(err, &apiErr) || apiErr.Code != contract.ErrConflict {
		t.Fatalf("unstaged blob accepted: %v", err)
	}
	unregistered := makeRecord(contract.NewEpoch(), 1, "/d", nil, nil, nil)
	if _, err := s.CommitRecord(binding, unregistered, project); !errors.As(err, &apiErr) || apiErr.Code != contract.ErrConflict {
		t.Fatalf("unregistered epoch accepted: %v", err)
	}
	other := binding
	other.Target = "other-web"
	if _, err := s.CommitRecord(other, makeRecord(epoch, 3, "/e", nil, nil, nil), project); !errors.As(err, &apiErr) || apiErr.Code != contract.ErrTargetOutOfScope {
		t.Fatalf("cross-target record accepted: %v", err)
	}
	if _, err := s.StageBlob(binding, epoch, 3, contract.PartRequestBody, digest([]byte("x")), strings.NewReader("y")); !errors.As(err, &apiErr) || apiErr.Code != contract.ErrInvalidRequest {
		t.Fatalf("digest mismatch accepted: %v", err)
	}
	if _, err := s.StageBlob(binding, epoch, 3, "../../etc/passwd", digest([]byte("x")), strings.NewReader("x")); err == nil {
		t.Fatal("unsafe part accepted")
	}
	if n := countEvents(t, s); n != 1 {
		t.Fatalf("rejected operations produced events: %d", n)
	}
}

func TestTamperedEvidenceFailsVerifiedAccess(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	epoch := contract.NewEpoch()
	s.RegisterEpoch(binding, epoch)
	reqA, reqB := bytes.Repeat([]byte("A"), 200000), bytes.Repeat([]byte("B"), 200000)
	recA := makeRecord(epoch, 1, "/a", nil, reqA, nil)
	recB := makeRecord(epoch, 2, "/b", nil, reqB, nil)
	stageAll(t, s, recA, reqA, nil)
	stageAll(t, s, recB, reqB, nil)
	ra, _ := s.CommitRecord(binding, recA, project)
	rb, _ := s.CommitRecord(binding, recB, project)
	blobFile := func(id string) string {
		var entry recordEntry
		s.View(func(tx *Tx) error { _, err := tx.Get(bucketRecords, id, &entry); return err })
		return s.blobPath(entry.Blobs[0].BlobID)
	}
	pathA, pathB := blobFile(ra.EvidenceID), blobFile(rb.EvidenceID)

	// Swapping blob files between records fails the context binding.
	dataA, _ := os.ReadFile(pathA)
	dataB, _ := os.ReadFile(pathB)
	os.WriteFile(pathA, dataB, 0o600)
	if err := s.VerifyRecord(ra.EvidenceID); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("swapped blob accepted: %v", err)
	}
	// A flipped ciphertext byte fails authentication mid-stream.
	flipped := append([]byte{}, dataA...)
	flipped[len(flipped)/2] ^= 0x40
	os.WriteFile(pathA, flipped, 0o600)
	if err := s.VerifyRecord(ra.EvidenceID); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("flipped blob accepted: %v", err)
	}
	// A truncated blob fails.
	os.WriteFile(pathA, dataA[:len(dataA)-100], 0o600)
	if err := s.VerifyRecord(ra.EvidenceID); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("truncated blob accepted: %v", err)
	}
	os.WriteFile(pathA, dataA, 0o600)
	if err := s.VerifyRecord(ra.EvidenceID); err != nil {
		t.Fatalf("restored blob rejected: %v", err)
	}
	// A tampered envelope in the catalog fails (a new record keeps it in
	// bucketEnvelopes: layout.go).
	s.Update(func(tx *Tx) error {
		sealed := append([]byte(nil), tx.GetRaw(bucketEnvelopes, rb.EvidenceID)...)
		sealed[len(sealed)-3] ^= 1
		return tx.PutRaw(bucketEnvelopes, rb.EvidenceID, sealed)
	})
	if _, _, err := s.RawRecord(rb.EvidenceID); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("tampered envelope accepted: %v", err)
	}
	s.Close()
	// The wrong key cannot open the store at all.
	otherKey := filepath.Join(filepath.Dir(e.keyFile), "other.key")
	seal.GenerateKeyFile(otherKey, "test")
	if _, err := e.tryOpen(Options{Dir: e.dir, KeyFile: otherKey, Installation: testInstallation}); err == nil || !strings.Contains(err.Error(), "created with key") {
		t.Fatalf("wrong key accepted: %v", err)
	}
	if _, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: "another-install"}); err == nil {
		t.Fatal("installation mismatch accepted")
	}
}

func TestFaultBoundariesRecoverWithoutDuplicatesOrLoss(t *testing.T) {
	e := newEnv(t)
	boom := errors.New("injected fault")
	var failRename, failCommit atomic.Bool
	faults := &Faults{
		AfterBlobRename: func() error {
			if failRename.Load() {
				return boom
			}
			return nil
		},
		BeforeRecordCommit: func() error {
			if failCommit.Load() {
				return boom
			}
			return nil
		},
	}
	s := e.open(t, faults)
	epoch := contract.NewEpoch()
	s.RegisterEpoch(binding, epoch)
	req := []byte("fault-test")
	rec := makeRecord(epoch, 1, "/f", nil, req, nil)

	// Fault after the blob is renamed but before the catalog knows it: the
	// producer never received a receipt; the file is an orphan.
	failRename.Store(true)
	if _, err := s.StageBlob(binding, epoch, 1, contract.PartRequestBody, digest(req), bytes.NewReader(req)); !errors.Is(err, boom) {
		t.Fatalf("expected injected fault, got %v", err)
	}
	failRename.Store(false)
	// Also leave an incomplete temp file behind, as a crash mid-write would.
	os.WriteFile(filepath.Join(e.dir, "blobs", "staging", "bl_partial.tmp"), []byte("partial"), 0o600)
	s.Close()
	s = e.open(t, faults)
	rep := s.Recovery()
	if rep.RemovedOrphanBlobs != 1 || rep.RemovedTempFiles != 1 {
		t.Fatalf("recovery = %+v", rep)
	}
	// Producer retries; a fault inside the commit transaction rolls back
	// everything (no record, no event, staged blob still pending).
	stageAll(t, s, rec, req, nil)
	failCommit.Store(true)
	if _, err := s.CommitRecord(binding, rec, project); !errors.Is(err, boom) {
		t.Fatalf("expected injected commit fault, got %v", err)
	}
	failCommit.Store(false)
	if _, found, _ := s.Observation(rec.Identity.EvidenceID()); found || countEvents(t, s) != 0 {
		t.Fatal("aborted commit is visible")
	}
	s.Close()
	s = e.open(t, nil)
	defer s.Close()
	if s.Recovery().PendingStaged != 1 {
		t.Fatalf("staged blob lost: %+v", s.Recovery())
	}
	receipt, err := s.CommitRecord(binding, rec, project)
	if err != nil || receipt.Duplicate {
		t.Fatalf("retry commit: %+v %v", receipt, err)
	}
	if again, _ := s.CommitRecord(binding, rec, project); !again.Duplicate {
		t.Fatal("second retry not deduplicated")
	}
	if countEvents(t, s) != 1 {
		t.Fatal("retries duplicated observations")
	}
}

// TestCrashHelper is the child process for TestProcessCrashAtDurabilityBoundaries.
func TestCrashHelper(t *testing.T) {
	point := os.Getenv("SENTRY_STORE_CRASH_POINT")
	if point == "" {
		t.Skip("helper process only")
	}
	kill := func() { syscall.Kill(os.Getpid(), syscall.SIGKILL); select {} }
	faults := &Faults{}
	switch point {
	case "after_blob_sync":
		faults.AfterBlobSync = func() error { kill(); return nil }
	case "after_blob_rename":
		faults.AfterBlobRename = func() error { kill(); return nil }
	case "before_record_commit":
		faults.BeforeRecordCommit = func() error { kill(); return nil }
	case "after_record_commit":
		faults.AfterRecordCommit = func() { kill() }
	}
	e := env{dir: os.Getenv("SENTRY_STORE_DIR"), keyFile: os.Getenv("SENTRY_STORE_KEY"), runtimeDSN: os.Getenv("SENTRY_STORE_DSN")}
	s := e.open(t, faults)
	epoch := os.Getenv("SENTRY_STORE_EPOCH")
	req := []byte("crash-payload")
	rec := makeRecord(epoch, 1, "/crash", nil, req, nil)
	stageAll(t, s, rec, req, nil)
	s.CommitRecord(binding, rec, project)
	t.Fatal("helper should have been killed")
}

// TestProcessCrashAtDurabilityBoundaries SIGKILLs a real process at each
// durability boundary, reopens the store and checks that the producer's retry
// yields exactly one record and one journal event.
func TestProcessCrashAtDurabilityBoundaries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGKILL")
	}
	for _, point := range []string{"after_blob_sync", "after_blob_rename", "before_record_commit", "after_record_commit"} {
		t.Run(point, func(t *testing.T) {
			e := newEnv(t)
			s := e.open(t, nil)
			epoch := contract.NewEpoch()
			s.RegisterEpoch(binding, epoch)
			s.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestCrashHelper$", "-test.v")
			cmd.Env = append(os.Environ(), "SENTRY_STORE_CRASH_POINT="+point, "SENTRY_STORE_DIR="+e.dir, "SENTRY_STORE_KEY="+e.keyFile, "SENTRY_STORE_EPOCH="+epoch, "SENTRY_STORE_DSN="+e.runtimeDSN)
			out, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("helper was not killed: %v\n%s", err, out)
			}
			s = e.open(t, nil)
			defer s.Close()
			id := makeRecord(epoch, 1, "/crash", nil, nil, nil).Identity.EvidenceID()
			_, committed, _ := s.Observation(id)
			wantCommitted := point == "after_record_commit"
			if committed != wantCommitted {
				t.Fatalf("committed after crash = %v, want %v (recovery %+v)", committed, wantCommitted, s.Recovery())
			}
			// Producer retry (it never saw a receipt in any crash case).
			req := []byte("crash-payload")
			rec := makeRecord(epoch, 1, "/crash", nil, req, nil)
			stageAll(t, s, rec, req, nil)
			receipt, err := s.CommitRecord(binding, rec, project)
			if err != nil {
				t.Fatalf("retry after crash: %v", err)
			}
			if receipt.Duplicate != wantCommitted {
				t.Fatalf("duplicate = %v", receipt.Duplicate)
			}
			if n := countEvents(t, s); n != 1 {
				t.Fatalf("%d journal events after crash+retry", n)
			}
			if err := s.VerifyRecord(id); err != nil {
				t.Fatalf("record not verifiable after crash: %v", err)
			}
		})
	}
}

// TestJournalFloorNeverPassesAProtectedConsumer: pruning stops at the
// lowest protected checkpoint (a consumer with none holds everything) and
// resumes, bounded per append, once the consumer moves on; a recorded gap
// is durable in the audit log and the consumer's state
// (docs/metadata-lifecycle.md section 3).
func TestJournalFloorNeverPassesAProtectedConsumer(t *testing.T) {
	e := newEnv(t)
	s, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, JournalRetention: 5, ProtectedConsumers: []string{"slow", "fast"}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	appendN := func(n int) {
		for i := 0; i < n; i++ {
			if err := s.Update(func(tx *Tx) error {
				_, err := tx.AppendEvent(contract.Event{Type: contract.EventCoverageChanged, Target: "a", Subject: contract.Subject{Kind: "coverage", ID: fmt.Sprint(i)}})
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	checkpoint := func(name string, seq uint64) {
		if err := s.Update(func(tx *Tx) error { return tx.SetCheckpoint(name, seq) }); err != nil {
			t.Fatal(err)
		}
	}
	state := func() JournalState {
		js, err := s.JournalState()
		if err != nil {
			t.Fatal(err)
		}
		return js
	}
	checkpoint("fast", 1000)
	appendN(20)
	if js := state(); js.Head != 20 || js.Floor != 0 || js.HeldBack != 15 || len(js.Consumers) != 2 || js.Consumers[0].Checkpoint != 0 {
		t.Fatalf("a consumer with no checkpoint must hold the floor: %+v", js)
	}
	checkpoint("slow", 8)
	appendN(1)
	if js := state(); js.Floor != 8 || js.HeldBack != 8 {
		t.Fatalf("the floor must stop at the slow consumer's checkpoint: %+v", js)
	}
	checkpoint("slow", 21)
	appendN(1)
	if js := state(); js.Floor != 17 || js.HeldBack != 0 {
		t.Fatalf("pruning must resume once the consumer moves on: %+v", js)
	}
	if _, _, _, _, err := s.ReadEvents(8, 10, 10, nil); !errors.Is(err, ErrCursorExpired) {
		t.Fatalf("a cursor below the floor: %v", err)
	}

	if err := s.Update(func(tx *Tx) error { return tx.RecordConsumerGap("slow", 3, 17) }); err != nil {
		t.Fatal(err)
	}
	js := state()
	if g := js.Consumers[0].LastGap; js.Consumers[0].Checkpoint != 17 || g == nil || g.From != 3 || g.To != 17 || g.RecordedAt.IsZero() {
		t.Fatalf("recorded gap %+v", js.Consumers[0])
	}
	var audited []contract.AuditEntry
	s.View(func(tx *Tx) error {
		return tx.ForEach(bucketAudit, "", "", func(_ string, raw []byte) error {
			var a contract.AuditEntry
			json.Unmarshal(raw, &a)
			if a.Operation == "journal.consumer_gap" {
				audited = append(audited, a)
			}
			return nil
		})
	})
	if len(audited) != 1 || audited[0].Subject != "slow" || audited[0].Outcome != "failed" || !strings.Contains(audited[0].Reason, "4 to 17") {
		t.Fatalf("gap audit %+v", audited)
	}
}

func TestJournalCursorsWaitAndRetention(t *testing.T) {
	e := newEnv(t)
	s, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation, JournalRetention: 5})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	appendN := func(n int, target string) {
		for i := 0; i < n; i++ {
			if err := s.Update(func(tx *Tx) error {
				_, err := tx.AppendEvent(contract.Event{Type: contract.EventCoverageChanged, Target: target, Subject: contract.Subject{Kind: "coverage", ID: fmt.Sprint(i)}})
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	appendN(3, "a")
	events, last, head, _, err := s.ReadEvents(1, 10, 10, func(e *contract.Event) bool { return e.Target == "a" })
	if err != nil || len(events) != 2 || last != 3 || head != 3 || events[0].EventID != contract.EventID(2) {
		t.Fatalf("read after 1: %+v last=%d head=%d err=%v", events, last, head, err)
	}
	// Wait unblocks when another transaction appends.
	done := make(chan bool)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done <- s.WaitForEvents(ctx, 3)
	}()
	time.Sleep(20 * time.Millisecond)
	appendN(1, "b")
	if !<-done {
		t.Fatal("waiter not woken")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	if s.WaitForEvents(ctx, 4) {
		t.Fatal("waiter returned without new events")
	}
	cancel()
	// Retention keeps the newest 5 events and raises the floor.
	appendN(6, "a")
	if _, _, _, floor, err := s.ReadEvents(9, 10, 10, nil); err != nil || floor != 5 {
		t.Fatalf("floor = %d err = %v", floor, err)
	}
	if _, _, _, _, err := s.ReadEvents(2, 10, 10, nil); !errors.Is(err, ErrCursorExpired) {
		t.Fatalf("pruned cursor: %v", err)
	}
	if _, _, _, _, err := s.ReadEvents(99, 10, 10, nil); !errors.Is(err, ErrCursorAhead) {
		t.Fatalf("future cursor: %v", err)
	}
	// Scan limits bound work for filtered reads.
	events, last, _, _, _ = s.ReadEvents(5, 10, 2, func(*contract.Event) bool { return false })
	if len(events) != 0 || last != 7 {
		t.Fatalf("scan limit: %d events last=%d", len(events), last)
	}
}

func TestCheckpointCommitsWithConsequences(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	s.Update(func(tx *Tx) error {
		if err := tx.Put("findings", "f1", map[string]int{"n": 1}); err != nil {
			return err
		}
		return tx.SetCheckpoint("detector", 10)
	})
	failed := s.Update(func(tx *Tx) error {
		tx.Put("findings", "f2", map[string]int{"n": 2})
		tx.SetCheckpoint("detector", 20)
		return errors.New("consumer failed")
	})
	if failed == nil {
		t.Fatal("expected failure")
	}
	s.View(func(tx *Tx) error {
		if tx.Checkpoint("detector") != 10 || tx.GetRaw("findings", "f2") != nil || tx.GetRaw("findings", "f1") == nil {
			t.Fatal("checkpoint and consequences diverged")
		}
		return nil
	})
}

func TestSingleOwnerAndPrivateDirectory(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	if _, err := e.tryOpen(Options{Dir: e.dir, KeyFile: e.keyFile, Installation: testInstallation}); !errors.Is(err, ErrLocked) {
		t.Fatalf("second owner allowed: %v", err)
	}
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	// Establish the insecure mode explicitly even when the test runner uses a private umask.
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Dir: open, KeyFile: e.keyFile, Installation: testInstallation}); err == nil {
		t.Fatal("group/other-accessible state directory accepted")
	}
	if e.postgres() {
		return
	}
	info, _ := os.Stat(filepath.Join(e.dir, "catalog.db"))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("catalog mode %v", info.Mode().Perm())
	}
}

// TestSeededSecretsStayOutOfStateFiles commits a record whose URI, headers
// and bodies carry unique markers, then scans every file under the state
// directory for the markers and their SHA-256 digests.
func TestSeededSecretsStayOutOfStateFiles(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	epoch := contract.NewEpoch()
	s.RegisterEpoch(binding, epoch)
	uriMarker, headerMarker, bodyMarker := "URIMARKER7f3a", "HDRMARKER9c1e", "BODYMARKER2b8d"
	req := []byte("password=" + bodyMarker)
	resp := []byte("token " + bodyMarker + " end")
	rec := makeRecord(epoch, 1, "/login?next="+uriMarker, map[string][]string{"Authorization": {"Bearer " + headerMarker}}, req, resp)
	stageAll(t, s, rec, req, resp)
	if _, err := s.CommitRecord(binding, rec, project); err != nil {
		t.Fatal(err)
	}
	s.Close()
	needles := [][]byte{[]byte(uriMarker), []byte(headerMarker), []byte(bodyMarker), []byte(digest(req)), []byte(digest(resp))}
	dirs := []string{e.dir}
	if e.postgres() {
		// The PostgreSQL catalog: its heap, WAL and server log, after a
		// checkpoint writes everything out.
		srv := pgtest.Shared(t)
		srv.Super(t, "postgres", "CHECKPOINT")
		dirs = append(dirs, srv.Dir, srv.LogPath())
	}
	scanned := 0
	for _, dir := range dirs {
		filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			data, _ := os.ReadFile(path)
			scanned++
			for _, n := range needles {
				if bytes.Contains(data, n) {
					t.Errorf("%s contains plaintext marker %q", path, n)
				}
			}
			return nil
		})
	}
	t.Logf("scanned %d files under %v", scanned, dirs)
}

type patternReader struct{ remaining int64 }

func (p *patternReader) Read(b []byte) (int, error) {
	if p.remaining == 0 {
		return 0, io.EOF
	}
	if int64(len(b)) > p.remaining {
		b = b[:p.remaining]
	}
	for i := range b {
		b[i] = byte(i ^ 0x5a)
	}
	p.remaining -= int64(len(b))
	return len(b), nil
}

// TestLargeBodyStreamsWithBoundedMemory stages and reads back 192 MiB without
// buffering it, sampling live heap usage throughout.
// The measurement runs in its own test process, so nothing else in this
// package's process allocates during it, and asserts on the live heap
// (runtime/metrics /gc/heap/live:bytes, what a GC found reachable): a
// streaming path retains little whatever the CPU contention. HeapInuse,
// which also counts garbage a starved GC has not reclaimed yet, is logged
// only. (Under full-suite load it once reached 62.7 MiB while the live
// heap stayed small.)
func TestLargeBodyStreamsWithBoundedMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("large body")
	}
	if os.Getenv("SENTRY_STORE_MEMORY_PROCESS") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestLargeBodyStreamsWithBoundedMemory$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), "SENTRY_STORE_MEMORY_PROCESS=1")
		out, err := cmd.CombinedOutput()
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if strings.Contains(line, "MiB") || strings.Contains(line, "FAIL") || strings.Contains(line, "store_test.go") {
				t.Log(strings.TrimSpace(line))
			}
		}
		if err != nil {
			t.Fatalf("isolated measurement: %v", err)
		}
		return
	}
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	epoch := contract.NewEpoch()
	s.RegisterEpoch(binding, epoch)
	const size = 192 << 20
	h := sha256.New()
	io.Copy(h, &patternReader{remaining: size})
	sum := hex.EncodeToString(h.Sum(nil))

	var peak, peakLive atomic.Uint64
	live := func() uint64 {
		m := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
		metrics.Read(m)
		return m[0].Value.Uint64()
	}
	stop := make(chan struct{})
	go func() {
		var ms runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
			runtime.ReadMemStats(&ms)
			if ms.HeapInuse > peak.Load() {
				peak.Store(ms.HeapInuse)
			}
			if l := live(); l > peakLive.Load() {
				peakLive.Store(l)
			}
		}
	}()
	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	baseLive := live()
	start := time.Now()
	if _, err := s.StageBlob(binding, epoch, 1, contract.PartRequestBody, sum, &patternReader{remaining: size}); err != nil {
		t.Fatal(err)
	}
	stageTime := time.Since(start)
	rec := makeRecord(epoch, 1, "/big", nil, nil, nil)
	rec.HTTP.Request.Body = contract.BodyAccounting{Declared: size, Received: size, Forwarded: size, Retained: size, SHA256: sum, Complete: true, Termination: contract.TermEOF, Part: contract.PartRequestBody}
	rec.Blobs = []contract.BlobRef{{Part: contract.PartRequestBody, SHA256: sum, Size: size}}
	receipt, err := s.CommitRecord(binding, rec, project)
	if err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	body, err := s.OpenBody(receipt.EvidenceID, contract.PartRequestBody)
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, body)
	body.Close()
	readTime := time.Since(start)
	close(stop)
	if err != nil || n != size || !body.Verified() {
		t.Fatalf("read back %d bytes: %v", n, err)
	}
	runtime.GC() // the last cycle's live heap covers the read path
	if l := live(); l > peakLive.Load() {
		peakLive.Store(l)
	}
	growth := int64(peak.Load()) - int64(base.HeapInuse)
	liveGrowth := int64(peakLive.Load()) - int64(baseLive)
	t.Logf("192 MiB body: stage %v, verified read %v, peak live heap growth %.1f MiB (heap in use, garbage included: %.1f MiB)",
		stageTime.Round(time.Millisecond), readTime.Round(time.Millisecond), float64(liveGrowth)/(1<<20), float64(growth)/(1<<20))
	if liveGrowth > 32<<20 {
		t.Fatalf("live heap grew %d bytes", liveGrowth)
	}
}

func TestQueryObservationsPagesAndBounds(t *testing.T) {
	e := newEnv(t)
	s := e.open(t, nil)
	defer s.Close()
	epoch := contract.NewEpoch()
	s.RegisterEpoch(binding, epoch)
	var ids []string
	for i := uint64(1); i <= 7; i++ {
		rec := makeRecord(epoch, i, fmt.Sprintf("/p%d", i), nil, nil, nil)
		r, err := s.CommitRecord(binding, rec, project)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, r.EvidenceID)
	}
	var got []string
	after := ""
	for page := 0; page < 10; page++ {
		obs, next, _, err := s.QueryObservations(ObservationScan{Target: binding.Target, After: after, Limit: 3, ScanLimit: 100})
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			got = append(got, o.EvidenceID)
		}
		if next == "" {
			break
		}
		after = next
	}
	if strings.Join(got, ",") != strings.Join(ids, ",") {
		t.Fatalf("paged = %v want %v", got, ids)
	}
	since := time.Date(2026, 10, 24, 20, 0, 0, 3, time.UTC)
	until := time.Date(2026, 10, 24, 20, 0, 0, 5, time.UTC)
	obs, _, _, _ := s.QueryObservations(ObservationScan{Target: binding.Target, Since: &since, Until: &until, Limit: 10, ScanLimit: 100})
	if len(obs) != 3 || obs[0].EvidenceID != ids[2] {
		t.Fatalf("time window returned %d", len(obs))
	}
	if obs, _, _, _ := s.QueryObservations(ObservationScan{Target: "other-web", Limit: 10, ScanLimit: 100}); len(obs) != 0 {
		t.Fatal("other target leaked")
	}
	if _, _, _, err := s.QueryObservations(ObservationScan{Target: binding.Target, After: "../x", Limit: 1, ScanLimit: 1}); !errors.Is(err, ErrBadPageToken) {
		t.Fatalf("bad token: %v", err)
	}
}
