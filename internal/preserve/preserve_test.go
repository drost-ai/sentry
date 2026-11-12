package preserve_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/archive/segment"
	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/awsconf"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/drost-ai/sentry/internal/ingest"
	"github.com/drost-ai/sentry/internal/keys"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/preserve"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

var ctx = context.Background()

const inst = "pv-test"

type env struct {
	t         *testing.T
	root      string
	dir       string
	keyFile   string
	dsn       string
	st        *store.Store
	ing       *ingest.Service
	ar        *archive.Archiver
	ret       *retention.Service
	pv        *preserve.Service
	writer    objstore.Store
	reader    objstore.Store
	deleter   objstore.Store
	routine   keys.Provider
	pkeys     keys.Provider
	clock     *time.Time
	mu        *sync.Mutex
	seq       uint64
	binding   store.ProducerBinding
	epoch     string
	custodian contract.Principal
	faults    *preserve.Faults
}

func newEnv(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	e := &env{t: t, root: root, dir: filepath.Join(root, "state"), keyFile: filepath.Join(root, "platform.key"), mu: &sync.Mutex{}, epoch: "pvepoch00000000000aaaaa",
		binding: store.ProducerBinding{Principal: "pr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Target: "demo-web", Producer: "gw-1"}, faults: &preserve.Faults{}}
	os.Mkdir(e.dir, 0o700)
	seal.GenerateKeyFile(e.keyFile, "test")
	now := time.Date(2026, 10, 26, 20, 0, 0, 0, time.UTC)
	e.clock = &now
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
		db := pgtest.Shared(t).NewDatabase(t)
		if _, err := pgcat.Migrate(ctx, pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_pv", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
		e.dsn = db.RuntimeDSN
	}
	keys.AddLocalKey(filepath.Join(root, "routine-ring"))
	keys.AddLocalKey(filepath.Join(root, "preservation-ring"))
	e.routine, _ = keys.OpenLocal(filepath.Join(root, "routine-ring"))
	e.pkeys, _ = keys.OpenLocal(filepath.Join(root, "preservation-ring"))
	e.startS3()
	e.open()
	return e
}

func (e *env) startS3() {
	dir := filepath.Join(e.root, "fixture")
	os.Mkdir(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "admin"), []byte("adm-token-0000000000000000"), 0o600)
	creds := []fixture.ObjectStoreCredential{
		{AccessKey: "AKIAWRITER", SecretKey: "w-secret", Prefix: inst + "/", Allow: []string{"s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts", "s3:GetObject", "s3:GetObjectVersion", "s3:ListBucketVersions", "s3:ListBucketMultipartUploads", "s3:GetBucketVersioning", "s3:GetLifecycleConfiguration", "s3:GetBucketObjectLockConfiguration", "s3:GetEncryptionConfiguration"}},
		{AccessKey: "AKIAREADER", SecretKey: "r-secret", Prefix: inst + "/", Allow: []string{"s3:GetObject", "s3:GetObjectVersion", "s3:ListBucketVersions"}},
		{AccessKey: "AKIADELETE", SecretKey: "d-secret", Prefix: inst + "/", Allow: []string{"s3:DeleteObjectVersion", "s3:ListBucketVersions"}},
	}
	fx, err := fixture.NewObjectStore(fixture.ObjectStoreConfig{Format: fixture.ObjectStoreFormat, Region: "us-test-1", Buckets: []fixture.ObjectStoreBucket{{Name: "archive", Versioning: "Enabled"}},
		Credentials: creds, AdminTokenFile: filepath.Join(dir, "admin")})
	if err != nil {
		e.t.Fatal(err)
	}
	srv := httptest.NewServer(fx)
	e.t.Cleanup(srv.Close)
	mk := func(c fixture.ObjectStoreCredential) objstore.Store {
		p := filepath.Join(dir, c.AccessKey+".json")
		data, _ := json.Marshal(map[string]string{"access_key_id": c.AccessKey, "secret_access_key": c.SecretKey})
		os.WriteFile(p, data, 0o600)
		cfg, err := awsconf.Load(ctx, awsconf.Settings{Region: "us-test-1", Endpoint: srv.URL, CredentialsFrom: awsconf.SourceStaticFile, CredentialsFile: p}, nil)
		if err != nil {
			e.t.Fatal(err)
		}
		return objstore.NewS3(cfg, "archive", inst+"/", srv.URL)
	}
	e.writer, e.reader, e.deleter = mk(creds[0]), mk(creds[1]), mk(creds[2])
}

func (e *env) now() time.Time          { e.mu.Lock(); defer e.mu.Unlock(); return *e.clock }
func (e *env) advance(d time.Duration) { e.mu.Lock(); *e.clock = e.clock.Add(d); e.mu.Unlock() }

func (e *env) open() {
	var db catalog.Backend
	if e.dsn != "" {
		b, err := pgcat.Open(ctx, pgcat.Options{ExperimentalWriterLanes: pgtest.WriterLanes(), DSN: e.dsn, Schema: "sentry_pv", AllowInsecureLocal: true})
		if err != nil {
			e.t.Fatal(err)
		}
		db = b
	}
	st, err := store.Open(store.Options{Dir: e.dir, KeyFile: e.keyFile, Installation: inst, Catalog: db, Clock: e.now})
	if err != nil {
		e.t.Fatal(err)
	}
	e.st = st
	e.t.Cleanup(func() { e.st.Close() })
	ar, err := archive.New(st, archive.Config{SegmentMaxAge: time.Minute, StagingDir: filepath.Join(e.dir, "archive-staging")}, e.writer, e.reader, e.routine, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	e.ar = ar
	st.SetColdReader(archive.NewCold(st, e.reader, e.routine))
	st.SetPreservedReader(preserve.NewReader(st, e.reader, e.pkeys))
	e.ing = ingest.New(st, nil)
	e.ing.AddExtender(ar.Extend)
	e.ing.AddExtender(retention.Extend)
	st.AddTargetPrefetcher(retention.Prefetch)
	if _, err := st.RegisterEpoch(e.binding, e.epoch); err != nil {
		e.t.Fatal(err)
	}
	e.ret = retention.New(st, &retention.Archive{Bucket: "archive", Prefix: inst + "/", Writer: e.writer, Deleter: e.deleter}, nil)
	e.pv, err = preserve.New(st, e.writer, e.reader, e.pkeys, filepath.Join(e.dir, "preservation-staging"), nil)
	if err != nil {
		e.t.Fatal(err)
	}
	e.pv.Faults = e.faults
	a := auth.New(st)
	_, digest := auth.NewToken(contract.RoleAdmin)
	admin, err := a.BootstrapAdmin(digest, true)
	if err != nil {
		e.t.Fatal(err)
	}
	if e.custodian.PrincipalID == "" {
		issued, err := a.CreatePrincipal(admin, contract.CreatePrincipalRequest{Name: "custodian", Role: contract.RoleCustodian})
		if err != nil {
			e.t.Fatal(err)
		}
		e.custodian = issued.Principal
		if _, err := a.CreateGrant(admin, contract.GrantSpec{Principal: e.custodian.PrincipalID, Targets: []string{"demo-web"},
			Capabilities: []string{contract.CapRetentionAdminister, contract.CapEvidenceHold}, Constraints: contract.GrantConstraints{MaxDurationSeconds: 60, MaxEvidenceAgeSeconds: 60, MaxPredicateConditions: 1, OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable}}); err != nil {
			e.t.Fatal(err)
		}
	}
}

func (e *env) reopen() { e.st.Close(); e.open() }

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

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
				Body: contract.BodyAccounting{Declared: int64(len(body)), Received: int64(len(body)), Forwarded: int64(len(body)), Retained: int64(len(body)), Complete: true, Termination: contract.TermEOF, SHA256: sum(body), Part: contract.PartRequestBody}},
			Response: contract.HTTPResponse{Status: 200, Origin: contract.OriginUpstream, Headers: map[string][]string{}, Body: contract.BodyAccounting{Complete: true, Termination: contract.TermNoBody}},
			Decision: contract.PolicyDecision{Disposition: contract.DispositionForwarded, Canonicalization: contract.CanonicalizationVersion},
		},
		Blobs: []contract.BlobRef{{Part: contract.PartRequestBody, SHA256: sum(body), Size: int64(len(body))}},
	}
	if _, err := e.st.StageBlob(e.binding, e.epoch, e.seq, contract.PartRequestBody, sum(body), bytes.NewReader(body)); err != nil {
		e.t.Fatal(err)
	}
	receipt, err := e.st.CommitRecord(e.binding, rec, e.ing.Project)
	if err != nil {
		e.t.Fatal(err)
	}
	return receipt.EvidenceID
}

func (e *env) archiveAll() {
	e.t.Helper()
	e.advance(time.Minute + time.Second)
	l, err := work.Acquire(e.st, archive.LeaseName, "archiver-test", 365*24*time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.ar.Step(ctx, l); err != nil {
		e.t.Fatal(err)
	}
}

// drain runs due items of queue through handle; failures are returned.
func (e *env) drain(queue, leaseName string, handle work.Handler) error {
	l, err := work.Acquire(e.st, leaseName, leaseName+"-test", 365*24*time.Hour)
	if err != nil {
		return err
	}
	for i := 0; i < 50; i++ {
		var items []work.Item
		e.st.View(func(tx *store.Tx) error { items, _ = work.Due(tx, queue, e.now(), 64); return nil })
		if len(items) == 0 {
			return nil
		}
		for _, it := range items {
			if err := handle(ctx, l, it); err != nil {
				e.st.Update(func(tx *store.Tx) error {
					cur, _ := work.Get(tx, it.Queue, it.Key)
					if cur == nil {
						return nil
					}
					return work.Retry(tx, *cur, e.now().Add(time.Minute), err.Error())
				})
				return err
			}
		}
	}
	return errors.New("items stay due")
}

func (e *env) preserveJobs() error { return e.drain(preserve.Queue, preserve.LeaseName, e.pv.Handle) }

func (e *env) retain() {
	e.t.Helper()
	e.st.Update(func(tx *store.Tx) error {
		return work.Enqueue(tx, retention.Queue, work.LaneBulk, "t:demo-web", e.now(), nil)
	})
	for i := 0; i < 5; i++ {
		e.drain(retention.Queue, retention.LeaseName, e.ret.Handle) // blocked deletions retry later
	}
}

func (e *env) applyRetention(raw, derived time.Duration) {
	e.t.Helper()
	spec := contract.RetentionPolicySpec{Format: contract.FormatRetentionPolicy, Target: "demo-web", Enabled: true, RawSeconds: int64(raw / time.Second), DerivedSeconds: int64(derived / time.Second), Scope: e.ret.Scope()}
	p, err := e.ret.Plan(e.custodian, contract.RetentionPlanRequest{Policy: spec})
	if err != nil || p.State != "applicable" {
		e.t.Fatalf("plan %+v %v", p, err)
	}
	if _, err := e.ret.Apply(e.custodian, "demo-web", contract.ApplyRetentionRequest{PlanID: p.PlanID}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) job(ids ...string) contract.PreservationJob {
	e.t.Helper()
	j, err := e.pv.Create(e.custodian, contract.PreservationRequest{Target: "demo-web", EvidenceIDs: ids, Reason: "incident evidence", IdempotencyKey: fmt.Sprintf("pv-key-%08d", len(ids)*1000+int(e.seq))})
	if err != nil {
		e.t.Fatal(err)
	}
	return j
}

func (e *env) getJob(id string) contract.PreservationJob {
	e.t.Helper()
	j, err := e.pv.Get(e.custodian, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return j
}

func read(st *store.Store, id string) ([]byte, string, error) {
	_, meta, err := st.RawRecord(id)
	if err != nil {
		return nil, "", err
	}
	b, err := st.OpenBody(id, contract.PartRequestBody)
	if err != nil {
		return nil, "", err
	}
	defer b.Close()
	data, err := io.ReadAll(b)
	if err == nil && !b.Verified() {
		err = errors.New("unverified")
	}
	return data, meta.Source, err
}

// E03-A29 (SC-11): preserved copies hold the same verified bytes under
// fresh payload keys wrapped by the separate preservation key; they stay
// readable after routine expiry and without the routine key, while the
// preservation key cannot unwrap routine payload keys.
func TestPreservedCopiesAreIndependent(t *testing.T) {
	e := newEnv(t)
	bodies := map[string][]byte{}
	var kept []string
	for i := 0; i < 3; i++ {
		b := bytes.Repeat([]byte(fmt.Sprintf("preserve me %d;", i)), 700)
		id := e.commit(fmt.Sprintf("/pv/%d", i), b)
		bodies[id] = b
		if i < 2 {
			kept = append(kept, id)
		}
	}
	other := e.commit("/unrelated", []byte("unrelated routine body"))
	e.archiveAll()
	var seg *archive.Segment
	e.st.View(func(tx *store.Tx) error {
		c, _ := archive.GetCustody(tx, other)
		if c != nil {
			seg, _ = archive.GetSegment(tx, c.SegmentID)
		}
		return nil
	})
	j := e.job(kept...)
	if err := e.preserveJobs(); err != nil {
		t.Fatal(err)
	}
	j = e.getJob(j.JobID)
	if j.State != contract.PreservationComplete {
		t.Fatalf("job %+v", j)
	}
	for _, r := range j.Records {
		if r.State != contract.PreservedDone || r.Source != store.SourceLocal || r.SegmentID == "" {
			t.Fatalf("record %+v", r)
		}
	}
	// Routine retention expires every routine copy, archived versions
	// included; the preserved records keep their projections.
	e.applyRetention(time.Hour, 2*time.Hour)
	e.advance(3 * time.Hour)
	e.retain()
	for id, b := range bodies {
		data, src, err := read(e.st, id)
		preserved := id == kept[0] || id == kept[1]
		switch {
		case preserved && (err != nil || src != store.SourcePreserved || !bytes.Equal(data, b)):
			t.Fatalf("preserved read: %v %s", err, src)
		case !preserved && !errors.Is(err, store.ErrExpired):
			t.Fatalf("unpreserved read: %v", err)
		}
		_, found, _ := e.st.Observation(id)
		if found != preserved {
			t.Fatalf("projection of %s kept=%v", id, found)
		}
	}
	// Without the routine key ring at all, preserved copies still read.
	os.RemoveAll(filepath.Join(e.root, "routine-ring"))
	keys.AddLocalKey(filepath.Join(e.root, "routine-ring"))
	e.routine, _ = keys.OpenLocal(filepath.Join(e.root, "routine-ring"))
	e.reopen()
	for _, id := range kept {
		if data, src, err := read(e.st, id); err != nil || src != store.SourcePreserved || !bytes.Equal(data, bodies[id]) {
			t.Fatalf("preserved read without the routine key: %v", err)
		}
	}
	// The preservation key cannot unwrap a routine payload key.
	if seg == nil || seg.Key == nil {
		t.Fatal("routine segment row")
	}
	b := keys.Binding{Installation: inst, Target: seg.Target, Class: seg.Class, Unit: seg.ID, Format: segment.Format}
	if _, err := e.pkeys.Unwrap(ctx, *seg.Key, b); err == nil {
		t.Fatal("the preservation key unwrapped a routine payload key")
	}
	if seg.Key.KeyRef == "" || seg.Key.KeyRef == e.pkeys.KeyRef() {
		t.Fatalf("routine and preservation key references %q %q", seg.Key.KeyRef, e.pkeys.KeyRef())
	}
}

// E03-A30 (SC-11): a job interrupted at each step keeps its sources
// protected from retention and finishes on retry with one preserved copy;
// a source that is gone produces an honest incomplete job.
func TestPreservationResumesAndReportsMissingSources(t *testing.T) {
	e := newEnv(t)
	// One record expires before anyone asks to preserve it.
	gone := e.commit("/gone", []byte("expires first"))
	e.archiveAll()
	e.applyRetention(time.Hour, 2*time.Hour)
	e.advance(90 * time.Minute)
	a := e.commit("/a", []byte("source a"))
	b := e.commit("/b", []byte("source b"))
	e.archiveAll()
	e.retain()
	if _, _, err := read(e.st, gone); !errors.Is(err, store.ErrExpired) {
		t.Fatalf("setup: %v", err)
	}
	j := e.job(a, b, gone)
	// From here a and b are past their raw period: only the claims keep
	// them while the job is interrupted.
	e.advance(61 * time.Minute)
	for _, r := range j.Records {
		if r.EvidenceID == gone && (r.State != contract.PreservedMissing || r.Reason == "") {
			t.Fatalf("expired source %+v", r)
		}
	}
	for _, window := range []string{"seal", "upload", "commit"} {
		fail := errors.New("injected crash after " + window)
		once := func() error { return fail }
		*e.faults = preserve.Faults{}
		switch window {
		case "seal":
			e.faults.AfterSeal = once
		case "upload":
			e.faults.AfterUpload = once
		case "commit":
			e.faults.BeforeCommit = once
		}
		if err := e.preserveJobs(); !errors.Is(err, fail) && (err == nil || !strings.Contains(err.Error(), fail.Error())) {
			t.Fatalf("%s: %v", window, err)
		}
		*e.faults = preserve.Faults{}
		// Meanwhile retention runs: the claimed sources stay.
		e.advance(2 * time.Minute)
		e.retain()
		for _, id := range []string{a, b} {
			if _, src, err := read(e.st, id); err != nil || src == store.SourcePreserved {
				t.Fatalf("source %s during the interrupted job (%s): %v %s", id, window, err, src)
			}
		}
		e.reopen()
	}
	e.advance(2 * time.Minute)
	if err := e.preserveJobs(); err != nil {
		t.Fatal(err)
	}
	j = e.getJob(j.JobID)
	if j.State != contract.PreservationIncomplete {
		t.Fatalf("job %+v", j)
	}
	segs := map[string]bool{}
	for _, r := range j.Records {
		switch r.EvidenceID {
		case gone:
			if r.State != contract.PreservedMissing {
				t.Fatalf("gone %+v", r)
			}
		default:
			if r.State != contract.PreservedDone {
				t.Fatalf("record %+v", r)
			}
			segs[r.SegmentID] = true
		}
	}
	if len(segs) != 1 {
		t.Fatalf("records preserved in %d segments", len(segs))
	}
	// Claims are released: routine copies now expire, preserved reads stay.
	e.advance(2 * time.Minute)
	e.retain()
	for id, want := range map[string]string{a: "source a", b: "source b"} {
		data, src, err := read(e.st, id)
		if err != nil || src != store.SourcePreserved || string(data) != want {
			t.Fatalf("read %s after routine expiry: %v %s", id, err, src)
		}
	}
	// The same idempotency key returns the same job.
	again, _ := e.pv.Create(e.custodian, contract.PreservationRequest{Target: "demo-web", EvidenceIDs: []string{a, b, gone}, Reason: "incident evidence", IdempotencyKey: fmt.Sprintf("pv-key-%08d", 3*1000+int(e.seq))})
	if again.JobID != j.JobID {
		t.Fatal("preservation idempotency")
	}
}

// E03-A30 (SC-11): a source that fails verification is reported
// unpreservable, never copied as if it were good.
func TestCorruptSourceIsUnpreservable(t *testing.T) {
	e := newEnv(t)
	before := map[string]bool{}
	filepath.Walk(filepath.Join(e.dir, "blobs"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			before[p] = true
		}
		return nil
	})
	bad := e.commit("/bad", bytes.Repeat([]byte("x"), 4096))
	good := e.commit("/good", []byte("good"))
	filepath.Walk(filepath.Join(e.dir, "blobs"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasSuffix(p, ".ssb") && !before[p] && info.Size() > 4096 {
			data, _ := os.ReadFile(p)
			data[len(data)/2] ^= 0xff
			os.WriteFile(p, data, 0o600)
		}
		return nil
	})
	j := e.job(bad, good)
	if err := e.preserveJobs(); err != nil {
		t.Fatal(err)
	}
	j = e.getJob(j.JobID)
	states := map[string]string{}
	for _, r := range j.Records {
		states[r.EvidenceID] = r.State
	}
	if j.State != contract.PreservationIncomplete || states[bad] != contract.PreservedCorrupt || states[good] != contract.PreservedDone {
		t.Fatalf("job %+v", j)
	}
}

// E03-A30 (SC-11): a preservation claim placed while a deletion is planned
// but not dispatched cancels it; the record is preserved, and its routine
// copy expires only after the job's final state.
func TestClaimCancelsPlannedDeletion(t *testing.T) {
	e := newEnv(t)
	x := e.commit("/x", []byte("x body"))
	e.archiveAll()
	e.applyRetention(time.Hour, 1000*time.Hour)
	e.advance(2 * time.Hour)
	e.ret.Faults = &retention.Faults{BeforeDispatch: func() error { return errors.New("crash before dispatch") }}
	e.retain()
	j := e.job(x)
	if j.Records[0].State != contract.PreservedPending {
		t.Fatalf("claim %+v", j.Records[0])
	}
	e.ret.Faults = nil
	e.advance(2 * time.Minute)
	e.retain()
	if _, src, err := read(e.st, x); err != nil || src == store.SourcePreserved {
		t.Fatalf("claimed source before the job ran: %v %s", err, src)
	}
	if err := e.preserveJobs(); err != nil {
		t.Fatal(err)
	}
	e.advance(2 * time.Minute)
	e.retain()
	if data, src, err := read(e.st, x); err != nil || src != store.SourcePreserved || string(data) != "x body" {
		t.Fatalf("after the job: %v %s", err, src)
	}
}
