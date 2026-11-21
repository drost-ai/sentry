package archive_test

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
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/archive/segment"
	"github.com/drost-ai/sentry/internal/awsconf"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/drost-ai/sentry/internal/ingest"
	"github.com/drost-ai/sentry/internal/keys"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

var ctx = context.Background()

const inst = "arch-test"

// env is a store with an archiver over a chosen object store.
type env struct {
	shared   bool
	t        *testing.T
	dir      string
	keyFile  string
	dsn      string
	st       *store.Store
	ing      *ingest.Service
	ar       *archive.Archiver
	writer   objstore.Store
	reader   objstore.Store
	deleter  objstore.Store
	other    objstore.Store
	ring     string
	s3URL    string
	s3Files  map[string]string
	kp       keys.Provider
	cfg      archive.Config
	clock    *time.Time
	mu       *sync.Mutex
	control  *fixture.Control
	seq      uint64
	epoch    string
	binding  store.ProducerBinding
	scanDirs []string
}

func newEnv(t *testing.T, kind string, cfg archive.Config) *env {
	t.Helper()
	root := t.TempDir()
	e := &env{t: t, dir: filepath.Join(root, "state"), keyFile: filepath.Join(root, "platform.key"), mu: &sync.Mutex{}, epoch: "archepoch000000000aaaa",
		binding: store.ProducerBinding{Principal: "pr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Target: "demo-web", Producer: "gw-1"}}
	os.Mkdir(e.dir, 0o700)
	seal.GenerateKeyFile(e.keyFile, "test")
	now := time.Date(2026, 10, 26, 20, 0, 0, 0, time.UTC)
	e.clock = &now
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
		db := pgtest.Shared(t).NewDatabase(t)
		if _, err := pgcat.Migrate(ctx, pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_arch", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
		e.dsn = db.RuntimeDSN
	}
	ring := filepath.Join(root, "ring")
	keys.AddLocalKey(ring)
	e.ring = ring
	kp, err := keys.OpenLocal(ring)
	if err != nil {
		t.Fatal(err)
	}
	e.kp = kp
	switch kind {
	case "local":
		aroot := filepath.Join(root, "archive")
		e.writer, _ = objstore.OpenLocal(aroot, inst, objstore.RoleWriter)
		e.reader, _ = objstore.OpenLocal(aroot, inst, objstore.RoleReader)
		e.deleter, _ = objstore.OpenLocal(aroot, inst, objstore.RoleDeleter)
		e.scanDirs = append(e.scanDirs, aroot)
	case "s3":
		e.startS3()
	}
	cfg.StagingDir = filepath.Join(e.dir, "archive-staging")
	e.cfg = cfg
	e.open()
	return e
}

func (e *env) startS3() {
	dir := e.t.TempDir()
	os.WriteFile(filepath.Join(dir, "admin"), []byte("adm-token-0000000000000000"), 0o600)
	creds := []fixture.ObjectStoreCredential{
		{AccessKey: "AKIAWRITER", SecretKey: "w-secret", Prefix: inst + "/", Allow: []string{"s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts", "s3:GetObject", "s3:GetObjectVersion", "s3:ListBucketVersions", "s3:ListBucketMultipartUploads", "s3:GetBucketVersioning", "s3:GetLifecycleConfiguration", "s3:GetBucketObjectLockConfiguration", "s3:GetEncryptionConfiguration"}},
		{AccessKey: "AKIAREADER", SecretKey: "r-secret", Prefix: inst + "/", Allow: []string{"s3:GetObject", "s3:GetObjectVersion", "s3:ListBucketVersions"}},
		{AccessKey: "AKIADELETE", SecretKey: "d-secret", Prefix: inst + "/", Allow: []string{"s3:DeleteObjectVersion", "s3:ListBucketVersions"}},
		{AccessKey: "AKIAOTHER", SecretKey: "o-secret", Prefix: "other-installation/", Allow: []string{"s3:PutObject", "s3:ListBucketMultipartUploads"}},
	}
	store, err := fixture.NewObjectStore(fixture.ObjectStoreConfig{Format: fixture.ObjectStoreFormat, Region: "us-test-1", Buckets: []fixture.ObjectStoreBucket{{Name: "archive", Versioning: "Enabled"}},
		Credentials: creds, AdminTokenFile: filepath.Join(dir, "admin")})
	if err != nil {
		e.t.Fatal(err)
	}
	srv := httptest.NewServer(store)
	e.t.Cleanup(srv.Close)
	e.control = &fixture.Control{URL: srv.URL, Token: "adm-token-0000000000000000"}
	e.s3URL, e.s3Files = srv.URL, map[string]string{}
	mk := func(c fixture.ObjectStoreCredential, prefix string) objstore.Store {
		p := filepath.Join(dir, c.AccessKey+".json")
		switch c.AccessKey {
		case "AKIAWRITER":
			e.s3Files["writer"] = p
		case "AKIAREADER":
			e.s3Files["reader"] = p
		}
		data, _ := json.Marshal(map[string]string{"access_key_id": c.AccessKey, "secret_access_key": c.SecretKey})
		os.WriteFile(p, data, 0o600)
		cfg, err := awsconf.Load(ctx, awsconf.Settings{Region: "us-test-1", Endpoint: srv.URL, CredentialsFrom: awsconf.SourceStaticFile, CredentialsFile: p}, nil)
		if err != nil {
			e.t.Fatal(err)
		}
		return objstore.NewS3(cfg, "archive", prefix, srv.URL)
	}
	e.writer, e.reader, e.deleter = mk(creds[0], inst+"/"), mk(creds[1], inst+"/"), mk(creds[2], inst+"/")
	e.other = mk(creds[3], "other-installation/")
}

func (e *env) now() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return *e.clock }

func (e *env) advance(d time.Duration) { e.mu.Lock(); *e.clock = e.clock.Add(d); e.mu.Unlock() }

func (e *env) open() {
	var db catalog.Backend
	if e.dsn != "" {
		b, err := pgcat.Open(ctx, pgcat.Options{ExperimentalWriterLanes: pgtest.WriterLanes(), ExperimentalIngestPriority: os.Getenv("SENTRY_TEST_INGEST_PRIORITY") == "1" && pgtest.WriterLanes() != 3, DSN: e.dsn, Schema: "sentry_arch", AllowInsecureLocal: true})
		if err != nil {
			e.t.Fatal(err)
		}
		db = b
	}
	st, err := store.Open(store.Options{ExperimentalSharedPayloads: e.shared, Dir: e.dir, KeyFile: e.keyFile, Installation: inst, Catalog: db, Clock: e.now})
	if err != nil {
		e.t.Fatal(err)
	}
	e.st = st
	if os.Getenv("SENTRY_TEST_MULTI_GROUP_PREFETCH") == "1" {
		st.EnableMultiGroupPrefetchExperiment()
	}
	ar, err := archive.New(st, e.cfg, e.writer, e.reader, e.kp, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	e.ar = ar
	if os.Getenv("SENTRY_TEST_ARCHIVE_GROUP_SUMMARIES") == "1" {
		ar.EnableGroupSummariesExperiment()
	}
	if os.Getenv("SENTRY_TEST_ARCHIVE_PLACEMENTS") == "1" {
		ar.EnablePlacementHintsExperiment()
	}
	if os.Getenv("SENTRY_TEST_ARCHIVE_NATIVE_FRAMES") == "1" {
		ar.EnableNativeFramePublicationExperiment()
	}
	e.ing = ingest.New(st, nil)
	e.ing.AddExtender(ar.Extend)
	if _, err := st.RegisterEpoch(e.binding, e.epoch); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { e.st.Close() })
}

func (e *env) reopen() {
	e.st.Close()
	e.open()
	if _, err := e.ar.Recover(); err != nil {
		e.t.Fatal(err)
	}
}

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// commit commits one record with a request body.
func (e *env) commit(uri string, body []byte) string {
	e.t.Helper()
	e.seq++
	at := e.now()
	rec := &contract.ProducerRecord{
		Format: contract.FormatProducerRecord, Identity: contract.EvidenceIdentity{Installation: inst, Target: "demo-web", Producer: "gw-1", Epoch: e.epoch, Sequence: e.seq},
		Kind: contract.KindHTTPTransaction, CapturePolicy: contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: contract.CaptureAvailabilityPreferred, Digest: strings.Repeat("0", 64)},
		ObservedAt: at, CompletedAt: at, SealedAt: at, Completeness: contract.Completeness{Status: contract.CompletenessComplete},
		HTTP: &contract.HTTPTransaction{
			ClientIdentity: contract.ClientIdentity{Method: "direct", TrustRule: "direct-edge-v1", IP: "192.0.2.7"},
			Connection:     contract.Connection{PeerIP: "192.0.2.7"},
			Request: contract.HTTPRequest{Method: "POST", Scheme: "http", RequestURI: uri, Headers: map[string][]string{},
				Body: contract.BodyAccounting{Declared: int64(len(body)), Received: int64(len(body)), Forwarded: int64(len(body)), Retained: int64(len(body)), Complete: true, Termination: contract.TermEOF, SHA256: digest(body), Part: contract.PartRequestBody}},
			Response: contract.HTTPResponse{Status: 200, Origin: contract.OriginUpstream, Headers: map[string][]string{}, Body: contract.BodyAccounting{Complete: true, Termination: contract.TermNoBody}},
			Decision: contract.PolicyDecision{Disposition: contract.DispositionForwarded, Canonicalization: contract.CanonicalizationVersion},
		},
		Blobs: []contract.BlobRef{{Part: contract.PartRequestBody, SHA256: digest(body), Size: int64(len(body))}},
	}
	if _, err := e.st.StageBlob(e.binding, e.epoch, e.seq, contract.PartRequestBody, digest(body), bytes.NewReader(body)); err != nil {
		e.t.Fatal(err)
	}
	receipt, err := e.st.CommitRecord(e.binding, rec, e.ing.Project)
	if err != nil {
		e.t.Fatal(err)
	}
	if receipt.Archive != contract.ArchivePending {
		e.t.Fatalf("receipt archive %s", receipt.Archive)
	}
	return receipt.EvidenceID
}

func (e *env) lease(owner string) work.Lease {
	e.t.Helper()
	l, err := work.Acquire(e.st, archive.LeaseName, owner, 365*24*time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	return l
}

func (e *env) custody(id string) *archive.Custody {
	var c *archive.Custody
	e.st.View(func(tx *store.Tx) error {
		var err error
		c, err = archive.GetCustody(tx, id)
		return err
	})
	return c
}

func (e *env) segment(id string) *archive.Segment {
	var s *archive.Segment
	e.st.View(func(tx *store.Tx) error {
		var err error
		s, err = archive.GetSegment(tx, id)
		return err
	})
	return s
}

// checkCommitted asserts a record is remote_committed with a readable,
// verified archived copy equal to its local bytes, and returns the segment.
func (e *env) checkCommitted(id string, body []byte) *archive.Segment {
	e.t.Helper()
	c := e.custody(id)
	if c == nil || c.State != contract.ArchiveCommitted || c.VersionID == "" || c.History[len(c.History)-1].Transition == contract.CustodyQueued {
		e.t.Fatalf("custody of %s: %+v", id, c)
	}
	obs, _, _ := e.st.Observation(id)
	if obs.Durability.Archive != contract.ArchiveCommitted {
		e.t.Fatalf("observation archive %s", obs.Durability.Archive)
	}
	seg := e.segment(c.SegmentID)
	if seg == nil || seg.State != archive.StateCommitted || seg.ManifestVer == "" {
		e.t.Fatalf("segment %+v", seg)
	}
	ra := objstore.ReaderAt{Ctx: ctx, Store: e.reader, Key: seg.ObjectKey, VersionID: seg.VersionID, Size: seg.Size}
	opened, err := segment.Open(ctx, ra, seg.Size, segment.Expect{SegmentID: seg.ID, Installation: inst, Target: seg.Target, Class: seg.Class}, e.kp.Unwrap)
	if err != nil {
		e.t.Fatal(err)
	}
	ent, ok := opened.Find(id, contract.PartRequestBody)
	if !ok {
		e.t.Fatalf("%s not in segment %s", id, seg.ID)
	}
	r, _ := opened.OpenEntry(ent)
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, body) {
		e.t.Fatalf("archived body: %v", err)
	}
	return seg
}

func (e *env) step(l work.Lease) error { return e.ar.Step(ctx, l) }

func forBoth(t *testing.T, f func(t *testing.T, kind string)) {
	for _, kind := range []string{"local", "s3"} {
		t.Run(kind, func(t *testing.T) { f(t, kind) })
	}
}

// E03-A18/A20 (SC-07): records are pending until the commitment proof is
// durable; the archive copy is the exact verified bytes; custody history
// appends; nothing is re-ingested.
func TestArchiveCommitsVerifiedSegments(t *testing.T) {
	forBoth(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, archive.Config{SegmentMaxAge: time.Minute})
		archive.RegisterHealthCensus(e.st)
		finishHealthCensus(t, e)
		bodies := map[string][]byte{}
		for i := 0; i < 5; i++ {
			b := []byte(fmt.Sprintf("archived body %d %s", i, strings.Repeat("x", i*1000)))
			bodies[e.commit(fmt.Sprintf("/archive/%d", i), b)] = b
		}
		if st := exactHealthCensus(t, e, 100000); st.Pending != 5 || st.Active != 0 || st.Committed != 0 {
			t.Fatalf("pending archive census %+v", st)
		}
		l := e.lease("a")
		if err := e.step(l); err != nil {
			t.Fatal(err)
		}
		for id := range bodies {
			if c := e.custody(id); c.State != contract.ArchivePending || c.SegmentID != "" {
				t.Fatalf("young records sealed early: %+v", c)
			}
		}
		e.advance(2 * time.Minute)
		if err := e.step(l); err != nil {
			t.Fatal(err)
		}
		var segID string
		for id, b := range bodies {
			seg := e.checkCommitted(id, b)
			if segID != "" && seg.ID != segID {
				t.Fatal("records of one target and class split across segments")
			}
			segID = seg.ID
		}
		if _, err := os.Stat(filepath.Join(e.cfg.StagingDir, segID+".dsa")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("staging file kept after commitment")
		}
		// Local bytes stay (eviction is retention's decision, SC-10).
		for id := range bodies {
			if err := e.st.VerifyRecord(id); err != nil {
				t.Fatalf("local copy after archival: %v", err)
			}
		}
		// custody.changed events, no new observation events.
		events, _, _, _, _ := e.st.ReadEvents(0, 1000, 1000, nil)
		counts := map[string]int{}
		for _, ev := range events {
			counts[ev.Type]++
		}
		if counts[contract.EventCustodyChanged] != 5 || counts[contract.EventObservationRecorded] != 5 {
			t.Fatalf("events %v", counts)
		}
		// The manifest binds the exact version and keyed digests only.
		seg := e.segment(segID)
		r, err := e.reader.GetRange(ctx, seg.ManifestKey, seg.ManifestVer, 0, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(r)
		r.Close()
		var m archive.Manifest
		if err := json.Unmarshal(raw, &m); err != nil || m.VersionID != seg.VersionID || m.SHA256 != seg.SHA256 || len(m.Records) != 5 {
			t.Fatalf("manifest %s %v", raw, err)
		}
		for _, b := range bodies {
			if bytes.Contains(raw, []byte(digest(b))) {
				t.Fatal("manifest carries a plaintext digest")
			}
		}
		if st := exactHealthCensus(t, e, 100000); st.Committed != 1 || st.Pending != 0 || st.Active != 0 {
			t.Fatalf("overview %+v", st)
		}
	})
}

func overview(e *env) (archive.Stats, error) {
	var st archive.Stats
	err := e.st.View(func(tx *store.Tx) error {
		var err error
		st, err = archive.Overview(tx, e.now(), 100000)
		return err
	})
	return st, err
}

var errCrash = errors.New("injected crash")

// E03-A18 (SC-07): a crash at each window of the protocol (after seal,
// after upload, after the manifest, before the catalog commit) is
// reconciled after a restart: the existing object or manifest is adopted
// only because it is exactly the sealed segment, nothing is overwritten,
// and every record commits once.
func TestArchiveCrashWindowsReconcile(t *testing.T) {
	for _, window := range []string{"after_seal", "after_upload", "after_manifest", "before_commit"} {
		t.Run(window, func(t *testing.T) {
			forBoth(t, func(t *testing.T, kind string) {
				e := newEnv(t, kind, archive.Config{SegmentMaxAge: time.Second})
				body := []byte("crash window body " + window)
				id := e.commit("/crash", body)
				e.advance(time.Minute)
				f := &archive.Faults{}
				hook := func() error { return errCrash }
				switch window {
				case "after_seal":
					f.AfterSeal = hook
				case "after_upload":
					f.AfterUpload = hook
				case "after_manifest":
					f.AfterManifest = hook
				case "before_commit":
					f.BeforeCommit = hook
				}
				e.ar.Faults = f
				l := e.lease("first")
				e.step(l)
				if c := e.custody(id); c.State == contract.ArchiveCommitted {
					t.Fatal("committed despite the crash")
				}
				// Restart: a new process takes the lease over at once.
				e.reopen()
				e.advance(10 * time.Minute)
				if err := e.step(e.lease("second")); err != nil {
					t.Fatal(err)
				}
				seg := e.checkCommitted(id, body)
				versions, err := e.reader.ListVersions(ctx, "")
				if err != nil {
					t.Fatal(err)
				}
				n := map[string]int{}
				for _, v := range versions {
					n[v.Key]++
				}
				if n[seg.ObjectKey] != 1 || n[seg.ManifestKey] != 1 {
					t.Fatalf("versions after recovery %v", n)
				}
				if c := e.custody(id); len(c.History) != 2 {
					t.Fatalf("history %+v", c.History)
				}
			})
		})
	}
}

// E03-A18/A19: a lost upload response (the fixture commits, then drops
// the connection) is reconciled by adopting the exact object; a foreign
// object already at the key is never overwritten or adopted: the records
// are archived again under a new segment.
func TestArchiveLostResponsesAndConflicts(t *testing.T) {
	e := newEnv(t, "s3", archive.Config{SegmentMaxAge: time.Second})
	body := []byte("lost response body")
	id := e.commit("/lost", body)
	e.advance(time.Minute)
	if err := e.control.Fault("PutObject", "drop_after_commit", 1, 0, ""); err != nil {
		t.Fatal(err)
	}
	l := e.lease("a")
	e.step(l) // the upload committed, its response was lost
	e.advance(time.Hour)
	if err := e.step(l); err != nil {
		t.Fatal(err)
	}
	seg := e.checkCommitted(id, body)
	vs, _, _ := e.control.Objects("archive")
	segVersions := 0
	for _, v := range vs {
		if v.Key == inst+"/"+seg.ObjectKey {
			segVersions++
		}
	}
	if segVersions != 1 {
		t.Fatalf("segment versions after a lost response: %d", segVersions)
	}

	// A conflicting object occupies the next segment's key (as a corrupted
	// or foreign writer would): predict the key by sealing, then plant an
	// object before the upload.
	body2 := []byte("conflict body")
	id2 := e.commit("/conflict", body2)
	e.advance(time.Minute)
	e.ar.Faults = &archive.Faults{AfterSeal: func() error { return errCrash }}
	e.step(l)
	sealedID := e.custody(id2).SegmentID
	planted := []byte("not the sealed segment")
	if _, err := e.writer.PutIfAbsent(ctx, "seg/"+sealedID+".dsa", bytes.NewReader(planted), int64(len(planted)), objstore.Checksum(planted)); err != nil {
		t.Fatal(err)
	}
	e.ar.Faults = nil
	e.advance(time.Hour)
	if err := e.step(l); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Hour)
	if err := e.step(l); err != nil {
		t.Fatal(err)
	}
	seg2 := e.checkCommitted(id2, body2)
	if seg2.ID == sealedID {
		t.Fatal("the conflicting object was adopted")
	}
	if old := e.segment(sealedID); old.State != archive.StateConflict || old.Conflict == "" {
		t.Fatalf("conflicting segment %+v", old)
	}
	v, err := e.reader.Head(ctx, "seg/"+sealedID+".dsa", "")
	if err != nil || v.Checksum != objstore.Checksum(planted) {
		t.Fatalf("the planted object changed: %+v %v", v, err)
	}
}

// E03-A19: a large segment uses multipart upload; an interrupted upload
// resumes from its recorded upload ID and parts; orphan uploads under the
// installation's prefix are aborted, never another installation's.
func TestArchiveMultipartResumeAndOrphanCleanup(t *testing.T) {
	e := newEnv(t, "s3", archive.Config{SegmentMaxAge: time.Second, MultipartThreshold: 6 << 20, PartSize: 5 << 20})
	big := bytes.Repeat([]byte("0123456789abcdef"), (12<<20)/16)
	id := e.commit("/big", big)
	e.advance(time.Minute)
	// The second part fails three times (more than the SDK retries).
	e.control.Do("POST", "/__fixture/faults", map[string]any{"op": "UploadPart", "mode": "fail", "count": 4, "status": 503, "code": "SlowDown"}, nil)
	l := e.lease("a")
	e.step(l)
	sealed := e.segment(e.custody(id).SegmentID)
	if sealed.UploadID == "" || len(sealed.Parts) < 2 {
		t.Fatalf("multipart not used: %+v", sealed)
	}
	e.advance(time.Hour)
	if err := e.step(l); err != nil {
		t.Fatal(err)
	}
	seg := e.checkCommitted(id, big)
	if !strings.Contains(seg.Checksum, "-") {
		t.Fatalf("multipart checksum %s", seg.Checksum)
	}
	// Orphans: an unrecorded upload under seg/ and one of another
	// installation.
	orphan, _ := e.writer.CreateUpload(ctx, "seg/sg_orphanorphanorphanorphanxx.dsa")
	other, _ := e.other.CreateUpload(ctx, "seg/theirs.dsa")
	n, err := e.ar.CleanupUploads(ctx)
	if err != nil || n != 1 {
		t.Fatalf("cleanup %d %v", n, err)
	}
	_, uploads, _ := e.control.Objects("archive")
	if len(uploads) != 1 || !strings.Contains(uploads[0], other) || strings.Contains(uploads[0], orphan) {
		t.Fatalf("uploads after cleanup %v", uploads)
	}
}

// E03-A10 (SC-07): an archiver whose lease was taken over cannot commit,
// even after completing its uploads; the new owner commits once.
func TestStaleArchiverCannotCommit(t *testing.T) {
	e := newEnv(t, "local", archive.Config{SegmentMaxAge: time.Second})
	body := []byte("stale archiver body")
	id := e.commit("/stale", body)
	e.advance(time.Minute)
	stale := e.lease("stale")
	e.ar.Faults = &archive.Faults{BeforeCommit: func() error { return errCrash }}
	e.step(stale)
	e.ar.Faults = nil
	fresh, err := work.Takeover(e.st, archive.LeaseName, "fresh", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e.advance(10 * time.Minute) // the segment's retry is due
	if err := e.step(stale); !errors.Is(err, work.ErrLeaseLost) {
		t.Fatalf("stale archiver: %v", err)
	}
	if c := e.custody(id); c.State == contract.ArchiveCommitted {
		t.Fatal("the stale archiver committed")
	}
	if err := e.step(fresh); err != nil {
		t.Fatal(err)
	}
	e.checkCommitted(id, body)
}

// E03-A17 (SC-07): seeded evidence values appear nowhere outside the
// encrypted objects: not in object keys, manifests, the fixture's
// operation log, the catalog or the staging directory.
func TestArchiveKeepsSeededValuesEncrypted(t *testing.T) {
	forBoth(t, func(t *testing.T, kind string) {
		e := newEnv(t, kind, archive.Config{SegmentMaxAge: time.Second})
		uriMarker, bodyMarker := "ARCHURI7d2c", "ARCHBODY9e41"
		body := []byte("secret=" + bodyMarker)
		id := e.commit("/login?token="+uriMarker, body)
		e.advance(time.Minute)
		if err := e.step(e.lease("a")); err != nil {
			t.Fatal(err)
		}
		e.checkCommitted(id, body)
		needles := [][]byte{[]byte(uriMarker), []byte(bodyMarker), []byte(digest(body))}
		versions, _ := e.reader.ListVersions(ctx, "")
		for _, v := range versions {
			for _, n := range needles {
				if strings.Contains(v.Key, string(n)) {
					t.Fatalf("object key %s carries %s", v.Key, n)
				}
			}
			r, err := e.reader.GetRange(ctx, v.Key, v.VersionID, 0, v.Size)
			if err != nil {
				t.Fatal(err)
			}
			data, _ := io.ReadAll(r)
			r.Close()
			for _, n := range needles {
				if bytes.Contains(data, n) {
					t.Fatalf("object %s carries %s", v.Key, n)
				}
			}
		}
		if e.control != nil {
			ops, _ := e.control.Log()
			logJSON, _ := json.Marshal(ops)
			for _, n := range needles {
				if bytes.Contains(logJSON, n) {
					t.Fatalf("fixture log carries %s", n)
				}
			}
		}
		e.st.Close()
		for _, dir := range append([]string{e.dir}, e.scanDirs...) {
			filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return nil
				}
				data, _ := os.ReadFile(path)
				for _, n := range needles {
					if bytes.Contains(data, n) {
						t.Errorf("%s carries %s", path, n)
					}
				}
				return nil
			})
		}
		e.open()
	})
}

// TestArchiveCrashHelper is the child process of
// TestArchiveProcessKilledAtEachWindow: it opens the parent's state and
// SIGKILLs itself at the configured window of the archive protocol.
func TestArchiveCrashHelper(t *testing.T) {
	window := os.Getenv("SENTRY_ARCHIVE_CRASH_WINDOW")
	if window == "" {
		t.Skip("helper process only")
	}
	var spec crashSpec
	json.Unmarshal([]byte(os.Getenv("SENTRY_ARCHIVE_CRASH_SPEC")), &spec)
	e := spec.env(t)
	kill := func() error { syscall.Kill(os.Getpid(), syscall.SIGKILL); select {} }
	f := &archive.Faults{}
	switch window {
	case "after_seal":
		f.AfterSeal = kill
	case "after_upload":
		f.AfterUpload = kill
	case "after_manifest":
		f.AfterManifest = kill
	case "before_commit":
		f.BeforeCommit = kill
	}
	e.ar.Faults = f
	e.ar.Step(ctx, e.lease("child"))
	t.Fatal("the helper was not killed")
}

// crashSpec lets the child reopen the parent's environment.
type crashSpec struct {
	Dir, KeyFile, DSN, Ring, Archive, S3URL string
	Files                                   map[string]string
	Now                                     time.Time
}

func (s crashSpec) env(t *testing.T) *env {
	kp, err := keys.OpenLocal(s.Ring)
	if err != nil {
		t.Fatal(err)
	}
	now := s.Now
	e := &env{t: t, dir: s.Dir, keyFile: s.KeyFile, dsn: s.DSN, kp: kp, mu: &sync.Mutex{}, clock: &now, epoch: "archepoch000000000aaaa",
		binding: store.ProducerBinding{Principal: "pr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Target: "demo-web", Producer: "gw-1"}}
	if s.Archive != "" {
		e.writer, _ = objstore.OpenLocal(s.Archive, inst, objstore.RoleWriter)
		e.reader, _ = objstore.OpenLocal(s.Archive, inst, objstore.RoleReader)
	} else {
		mk := func(file string) objstore.Store {
			cfg, err := awsconf.Load(ctx, awsconf.Settings{Region: "us-test-1", Endpoint: s.S3URL, CredentialsFrom: awsconf.SourceStaticFile, CredentialsFile: file}, nil)
			if err != nil {
				t.Fatal(err)
			}
			return objstore.NewS3(cfg, "archive", inst+"/", s.S3URL)
		}
		e.writer, e.reader = mk(s.Files["writer"]), mk(s.Files["reader"])
	}
	e.cfg = archive.Config{SegmentMaxAge: time.Second, StagingDir: filepath.Join(s.Dir, "archive-staging")}
	e.open()
	return e
}

// E03-A18 (SC-07): a real archiver process killed (SIGKILL) at each crash
// window leaves state the next process reconciles: every record commits
// once, with one object version and one manifest, adopted only because
// they are exactly the sealed segment.
func TestArchiveProcessKilledAtEachWindow(t *testing.T) {
	for _, window := range []string{"after_seal", "after_upload", "after_manifest", "before_commit"} {
		t.Run(window, func(t *testing.T) {
			forBoth(t, func(t *testing.T, kind string) {
				e := newEnv(t, kind, archive.Config{SegmentMaxAge: time.Second})
				body := []byte("killed archiver " + window)
				id := e.commit("/kill", body)
				e.advance(time.Minute)
				spec := crashSpec{Dir: e.dir, KeyFile: e.keyFile, DSN: e.dsn, Ring: ringOf(t, e), Now: e.now()}
				if kind == "local" {
					spec.Archive = e.scanDirs[0]
				} else {
					spec.S3URL, spec.Files = e.s3URL, e.s3Files
				}
				e.st.Close()
				data, _ := json.Marshal(spec)
				cmd := exec.Command(os.Args[0], "-test.run=^TestArchiveCrashHelper$", "-test.v")
				cmd.Env = append(os.Environ(), "SENTRY_ARCHIVE_CRASH_WINDOW="+window, "SENTRY_ARCHIVE_CRASH_SPEC="+string(data))
				out, err := cmd.CombinedOutput()
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
					t.Fatalf("helper was not killed: %v\n%s", err, out)
				}
				e.open()
				if _, err := e.ar.Recover(); err != nil {
					t.Fatal(err)
				}
				e.advance(10 * time.Minute)
				if err := e.step(e.lease("parent")); err != nil {
					t.Fatal(err)
				}
				seg := e.checkCommitted(id, body)
				versions, _ := e.reader.ListVersions(ctx, "")
				n := map[string]int{}
				for _, v := range versions {
					n[v.Key]++
				}
				if n[seg.ObjectKey] != 1 || n[seg.ManifestKey] != 1 {
					t.Fatalf("versions after the kill %v", n)
				}
			})
		})
	}
}

func ringOf(_ *testing.T, e *env) string { return e.ring }
