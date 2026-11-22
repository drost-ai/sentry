package retention_test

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
	"github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/awsconf"
	"github.com/drost-ai/sentry/internal/catalog"
	"github.com/drost-ai/sentry/internal/catalog/pgcat"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/drost-ai/sentry/internal/ingest"
	"github.com/drost-ai/sentry/internal/keys"
	"github.com/drost-ai/sentry/internal/pgtest"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

var ctx = context.Background()

const inst = "ret-test"

// env is a store with an archive over the S3 protocol fixture and a
// retention service, on a controllable clock.
type env struct {
	t           *testing.T
	dir         string
	keyFile     string
	dsn         string
	database    *pgtest.Database
	st          *store.Store
	ing         *ingest.Service
	ar          *archive.Archiver
	ret         *retention.Service
	arch        *retention.Archive
	writer      objstore.Store
	reader      objstore.Store
	deleter     objstore.Store
	foreign     objstore.Store
	kp          keys.Provider
	control     *fixture.Control
	clock       *time.Time
	mu          *sync.Mutex
	seq         uint64
	binding     store.ProducerBinding
	epoch       string
	shared      bool
	groupedHTTP bool
	// scopedNative opens the store with scoped native reads, as the sealed
	// runtime does.
	scopedNative bool
	paired       bool
	protected    []string
	journal      store.JournalLimits
	wrapCatalog  func(catalog.Backend) catalog.Backend
	storeFaults  *store.Faults
	admin        contract.Principal
	custody      contract.Principal
	scope        contract.RetentionScope
}

func newEnv(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	e := &env{t: t, dir: filepath.Join(root, "state"), keyFile: filepath.Join(root, "platform.key"), mu: &sync.Mutex{}, epoch: "retepoch0000000000aaaa",
		binding: store.ProducerBinding{Principal: "pr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Target: "demo-web", Producer: "gw-1"}}
	os.Mkdir(e.dir, 0o700)
	seal.GenerateKeyFile(e.keyFile, "test")
	now := time.Date(2026, 10, 26, 20, 0, 0, 0, time.UTC)
	e.clock = &now
	if os.Getenv("SENTRY_TEST_CATALOG") == "postgresql" {
		db := pgtest.Shared(t).NewDatabase(t)
		if _, err := pgcat.Migrate(ctx, pgcat.MigrateOptions{OwnerDSN: db.OwnerDSN, Schema: "sentry_ret", RuntimeRole: "sentry_runtime", AllowInsecureLocal: true}); err != nil {
			t.Fatal(err)
		}
		e.dsn = db.RuntimeDSN
		e.database = db
	}
	ring := filepath.Join(root, "ring")
	keys.AddLocalKey(ring)
	kp, err := keys.OpenLocal(ring)
	if err != nil {
		t.Fatal(err)
	}
	e.kp = kp
	e.startS3(root)
	e.open()
	return e
}

func (e *env) startS3(root string) {
	dir := filepath.Join(root, "fixture")
	os.Mkdir(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "admin"), []byte("adm-token-0000000000000000"), 0o600)
	creds := []fixture.ObjectStoreCredential{
		{AccessKey: "AKIAWRITER", SecretKey: "w-secret", Prefix: inst + "/", Allow: []string{"s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts", "s3:GetObject", "s3:GetObjectVersion", "s3:ListBucketVersions", "s3:ListBucketMultipartUploads", "s3:GetBucketVersioning", "s3:GetLifecycleConfiguration", "s3:GetBucketObjectLockConfiguration", "s3:GetEncryptionConfiguration"}},
		{AccessKey: "AKIAREADER", SecretKey: "r-secret", Prefix: inst + "/", Allow: []string{"s3:GetObject", "s3:GetObjectVersion", "s3:ListBucketVersions"}},
		{AccessKey: "AKIADELETE", SecretKey: "d-secret", Prefix: inst + "/", Allow: []string{"s3:DeleteObjectVersion", "s3:ListBucketVersions"}},
		{AccessKey: "AKIAOTHER", SecretKey: "o-secret", Prefix: "other-installation/", Allow: []string{"s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:ListBucketVersions"}},
	}
	fx, err := fixture.NewObjectStore(fixture.ObjectStoreConfig{Format: fixture.ObjectStoreFormat, Region: "us-test-1", Buckets: []fixture.ObjectStoreBucket{{Name: "archive", Versioning: "Enabled", ObjectLock: true}},
		Credentials: creds, AdminTokenFile: filepath.Join(dir, "admin")})
	if err != nil {
		e.t.Fatal(err)
	}
	srv := httptest.NewServer(fx)
	e.t.Cleanup(srv.Close)
	e.control = &fixture.Control{URL: srv.URL, Token: "adm-token-0000000000000000"}
	mk := func(c fixture.ObjectStoreCredential, prefix string) objstore.Store {
		p := filepath.Join(dir, c.AccessKey+".json")
		data, _ := json.Marshal(map[string]string{"access_key_id": c.AccessKey, "secret_access_key": c.SecretKey})
		os.WriteFile(p, data, 0o600)
		cfg, err := awsconf.Load(ctx, awsconf.Settings{Region: "us-test-1", Endpoint: srv.URL, CredentialsFrom: awsconf.SourceStaticFile, CredentialsFile: p}, nil)
		if err != nil {
			e.t.Fatal(err)
		}
		return objstore.NewS3(cfg, "archive", prefix, srv.URL)
	}
	e.writer, e.reader, e.deleter = mk(creds[0], inst+"/"), mk(creds[1], inst+"/"), mk(creds[2], inst+"/")
	e.foreign = mk(creds[3], "other-installation/")
}

func (e *env) now() time.Time          { e.mu.Lock(); defer e.mu.Unlock(); return *e.clock }
func (e *env) advance(d time.Duration) { e.mu.Lock(); *e.clock = e.clock.Add(d); e.mu.Unlock() }

func (e *env) open() {
	var db catalog.Backend
	if e.dsn != "" {
		b, err := pgcat.Open(ctx, pgcat.Options{ExperimentalWriterLanes: pgtest.WriterLanes(), ExperimentalIngestPriority: os.Getenv("SENTRY_TEST_INGEST_PRIORITY") == "1" && pgtest.WriterLanes() != 3, DSN: e.dsn, Schema: "sentry_ret", AllowInsecureLocal: true})
		if err != nil {
			e.t.Fatal(err)
		}
		db = b
	}
	if e.wrapCatalog != nil && db != nil {
		db = e.wrapCatalog(db)
	}
	st, err := store.Open(store.Options{Dir: e.dir, KeyFile: e.keyFile, Installation: inst, Catalog: db, Clock: e.now, Faults: e.storeFaults, ProtectedConsumers: e.protected, JournalLimits: e.journal, ExperimentalSharedPayloads: e.shared, ExperimentalGroupedHTTP: e.groupedHTTP, ExperimentalScopedNativeReads: e.scopedNative})
	if err != nil {
		e.t.Fatal(err)
	}
	e.st = st
	e.t.Cleanup(func() {
		if e.st != nil {
			e.st.Close()
			e.st = nil
		}
	})
	ar, err := archive.New(st, archive.Config{SegmentMaxAge: time.Minute, StagingDir: filepath.Join(e.dir, "archive-staging")}, e.writer, e.reader, e.kp, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	e.ar = ar
	if os.Getenv("SENTRY_TEST_ARCHIVE_GROUP_SUMMARIES") == "1" {
		ar.EnableGroupSummariesExperiment()
	}
	st.SetColdReader(archive.NewCold(st, e.reader, e.kp))
	e.ing = ingest.New(st, nil)
	e.ing.AddExtender(ar.Extend)
	e.ing.AddExtender(retention.Extend)
	st.AddTargetPrefetcher(retention.Prefetch)
	if _, err := st.RegisterEpoch(e.binding, e.epoch); err != nil {
		e.t.Fatal(err)
	}
	e.arch = &retention.Archive{Bucket: "archive", Prefix: inst + "/", Writer: e.writer, Deleter: e.deleter}
	e.ret = retention.New(st, e.arch, nil)
	if e.paired {
		retention.EnableCatalogPairsForTest(e.ret)
	}
	// Full batches however slow the machine (the race detector): tests
	// that count commits or steps rely on them, and the writer budget has
	// its own test.
	e.ret.Budget = time.Hour
	e.scope = e.ret.Scope()
	a := auth.New(st)
	_, digest := auth.NewToken(contract.RoleAdmin)
	admin, err := a.BootstrapAdmin(digest, true)
	if err != nil {
		e.t.Fatal(err)
	}
	e.admin = admin
	if e.custody.PrincipalID == "" {
		issued, err := a.CreatePrincipal(admin, contract.CreatePrincipalRequest{Name: "custodian", Role: contract.RoleCustodian})
		if err != nil {
			e.t.Fatal(err)
		}
		e.custody = issued.Principal
		if _, err := a.CreateGrant(admin, contract.GrantSpec{Principal: e.custody.PrincipalID, Targets: []string{"demo-web"},
			Capabilities: []string{contract.CapRetentionAdminister, contract.CapEvidenceHold}, Constraints: contract.GrantConstraints{MaxDurationSeconds: 60, MaxEvidenceAgeSeconds: 60, MaxPredicateConditions: 1, OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable}}); err != nil {
			e.t.Fatal(err)
		}
	}
}

func (e *env) reopen() {
	e.st.Close()
	e.open()
}

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func (e *env) commit(uri string, body []byte) string {
	e.t.Helper()
	e.seq++
	rec := e.stage(e.binding, e.epoch, e.seq, e.now(), uri, body)
	receipt, err := e.st.CommitRecord(e.binding, rec, e.ing.Project)
	if err != nil {
		e.t.Fatal(err)
	}
	return receipt.EvidenceID
}

// stage stages the body of a record of producer b observed at at and
// returns the record.
func (e *env) stage(b store.ProducerBinding, epoch string, seq uint64, at time.Time, uri string, body []byte) *contract.ProducerRecord {
	e.t.Helper()
	rec := record(b, epoch, seq, at, uri, body)
	if _, err := e.st.StageBlob(b, epoch, seq, contract.PartRequestBody, sum(body), bytes.NewReader(body)); err != nil {
		e.t.Fatal(err)
	}
	return rec
}

// record is a transaction record of producer b with a request body.
func record(b store.ProducerBinding, epoch string, seq uint64, at time.Time, uri string, body []byte) *contract.ProducerRecord {
	return &contract.ProducerRecord{
		Format: contract.FormatProducerRecord, Identity: contract.EvidenceIdentity{Installation: inst, Target: b.Target, Producer: b.Producer, Epoch: epoch, Sequence: seq},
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
}

// commitInline commits a record whose body is small enough to be kept in
// the catalog (as the gateway's batch staging does): its expiry removes no
// file.
func (e *env) commitInline(uri string, body []byte) string {
	e.t.Helper()
	e.seq++
	rec := record(e.binding, e.epoch, e.seq, e.now(), uri, body)
	res, err := e.st.StageBlobs(e.binding, []store.InlineBlob{{Epoch: e.epoch, Seq: e.seq, Part: contract.PartRequestBody, SHA256: sum(body), Data: body}})
	if err != nil || res[0].Err != nil {
		e.t.Fatalf("stage: %v %+v", err, res)
	}
	receipt, err := e.st.CommitRecord(e.binding, rec, e.ing.Project)
	if err != nil {
		e.t.Fatal(err)
	}
	return receipt.EvidenceID
}

// archiveAll seals and commits everything queued.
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

// run processes due retention items (wantErr tolerates blocked deletions).
func (e *env) run() {
	e.t.Helper()
	l, err := work.Acquire(e.st, retention.LeaseName, "retention-test", 365*24*time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	sharedLease, err := work.Acquire(e.st, retention.SharedLeaseName, "shared-retention-test", 365*24*time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		var items []work.Item
		e.st.View(func(tx *store.Tx) error {
			for _, queue := range []string{retention.Queue, retention.SharedQueue} {
				due, err := work.Due(tx, queue, e.now(), 64)
				if err != nil {
					return err
				}
				items = append(items, due...)
			}
			return nil
		})
		if len(items) == 0 {
			return
		}
		progressed := false
		stats := e.ret.Stats()
		for _, it := range items {
			lease := l
			if it.Queue == retention.SharedQueue {
				lease = sharedLease
			}
			err := e.ret.Handle(ctx, lease, it)
			if err != nil {
				// A blocked deletion is retried later with backoff.
				e.st.Update(func(tx *store.Tx) error {
					cur, _ := work.Get(tx, it.Queue, it.Key)
					if cur == nil {
						return nil
					}
					return work.Retry(tx, *cur, e.now().Add(time.Minute), err.Error())
				})
			}
			var cur *work.Item
			e.st.View(func(tx *store.Tx) error { cur, _ = work.Get(tx, it.Queue, it.Key); return nil })
			if cur == nil || cur.DueAt.After(e.now()) {
				progressed = true
			}
		}
		// A pass that filled its batch stays due and runs again at once.
		if after := e.ret.Stats(); after.Transactions != stats.Transactions && (after.IntentRows != stats.IntentRows || after.RawExpired != stats.RawExpired || after.DerivedExpired != stats.DerivedExpired) {
			progressed = true
		}
		if !progressed {
			e.t.Fatal("retention items stay due")
		}
	}
}

func (e *env) plan(spec contract.RetentionPolicySpec) contract.RetentionPlan {
	e.t.Helper()
	p, err := e.ret.Plan(e.custody, contract.RetentionPlanRequest{Policy: spec})
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

func (e *env) apply(spec contract.RetentionPolicySpec) contract.RetentionPolicy {
	e.t.Helper()
	p := e.plan(spec)
	if p.State != "applicable" {
		e.t.Fatalf("plan refused: %v", p.Problems)
	}
	pol, err := e.ret.Apply(e.custody, spec.Target, contract.ApplyRetentionRequest{PlanID: p.PlanID, Reason: "test"})
	if err != nil {
		e.t.Fatal(err)
	}
	return pol
}

func (e *env) spec(raw, derived time.Duration) contract.RetentionPolicySpec {
	return contract.RetentionPolicySpec{Format: contract.FormatRetentionPolicy, Target: "demo-web", Enabled: true, RawSeconds: int64(raw / time.Second), DerivedSeconds: int64(derived / time.Second), Scope: e.scope}
}

func (e *env) readErr(id string) error {
	_, _, err := e.st.RawRecord(id)
	if err != nil {
		return err
	}
	b, err := e.st.OpenBody(id, contract.PartRequestBody)
	if err != nil {
		return err
	}
	defer b.Close()
	_, err = io.ReadAll(b)
	return err
}

func (e *env) blobFiles() int {
	n := 0
	filepath.Walk(filepath.Join(e.dir, "blobs"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasSuffix(p, ".ssb") {
			n++
		}
		return nil
	})
	return n
}

func (e *env) versions() map[string]bool {
	vs, err := e.writer.ListVersions(ctx, "")
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]bool{}
	for _, v := range vs {
		out[v.Key+"@"+v.VersionID] = true
	}
	return out
}

func (e *env) segmentOf(id string) *archive.Segment {
	var seg *archive.Segment
	e.st.View(func(tx *store.Tx) error {
		c, _ := archive.GetCustody(tx, id)
		if c != nil {
			seg, _ = archive.GetSegment(tx, c.SegmentID)
		}
		return nil
	})
	return seg
}

// E03-A26 (SC-10): nothing is deleted until a reviewed policy is applied;
// then raw bytes, exact archived versions and finally projections expire,
// each leaving a tombstone, while foreign and predecessor objects stay.
func TestScopedExpiry(t *testing.T) {
	e := newEnv(t)
	bodies := map[string][]byte{}
	for i := 0; i < 3; i++ {
		b := bytes.Repeat([]byte(fmt.Sprintf("retained %d;", i)), 500)
		bodies[e.commit(fmt.Sprintf("/ret/%d", i), b)] = b
	}
	e.archiveAll()
	seg := e.segmentOf(firstKey(bodies))
	// Foreign objects: another installation's prefix, and an unknown
	// object under this installation's prefix (for example a
	// predecessor's).
	foreign, err := e.foreign.PutIfAbsent(ctx, "seg/sg_foreign.dsa", bytes.NewReader([]byte("foreign")), 7, objstore.Checksum([]byte("foreign")))
	if err != nil {
		t.Fatal(err)
	}
	stray, err := e.writer.PutIfAbsent(ctx, "seg/sg_predecessorxxxxxxxxxxxxxx.dsa", bytes.NewReader([]byte("stray")), 5, objstore.Checksum([]byte("stray")))
	if err != nil {
		t.Fatal(err)
	}
	// Off by default: time passing deletes nothing.
	e.advance(30 * 24 * time.Hour)
	e.run()
	for id := range bodies {
		if err := e.readErr(id); err != nil {
			t.Fatalf("read before any policy: %v", err)
		}
	}
	// A plan for another scope is refused and cannot be applied.
	wrong := e.spec(time.Hour, 2*time.Hour)
	wrong.Scope.CatalogID = "ct_predecessorxxxxxxxxxxxxx"
	if p := e.plan(wrong); p.State != "refused" || !strings.Contains(strings.Join(p.Problems, ";"), "scope") {
		t.Fatalf("foreign-scope plan %+v", p)
	} else if _, err := e.ret.Apply(e.custody, "demo-web", contract.ApplyRetentionRequest{PlanID: p.PlanID}); err == nil {
		t.Fatal("a refused plan was applied")
	}
	// The dry run reports the impact and deletes nothing.
	spec := e.spec(24*time.Hour, 60*24*time.Hour)
	p := e.plan(spec)
	if p.Impact.RawEligible != 3 || p.Impact.DerivedEligible != 0 || len(p.Classes) == 0 {
		t.Fatalf("plan impact %+v", p.Impact)
	}
	if e.blobFiles() != 3 {
		t.Fatal("planning deleted something")
	}
	e.apply(spec)
	e.run()
	for id := range bodies {
		if err := e.readErr(id); !errors.Is(err, store.ErrExpired) {
			t.Fatalf("read after raw expiry: %v", err)
		}
		if obs, found, _ := e.st.Observation(id); !found || obs.EvidenceID != id {
			t.Fatal("raw expiry removed the projection early")
		}
	}
	if n := e.blobFiles(); n != 0 {
		t.Fatalf("%d blob files remain", n)
	}
	vs := e.versions()
	if vs[seg.ObjectKey+"@"+seg.VersionID] || vs[seg.ManifestKey+"@"+seg.ManifestVer] {
		t.Fatal("the segment's exact versions were not deleted")
	}
	if !vs["seg/sg_predecessorxxxxxxxxxxxxxx.dsa@"+stray.VersionID] {
		t.Fatal("an object not recorded in this catalog was deleted")
	}
	if got, err := e.foreign.Head(ctx, "seg/sg_foreign.dsa", foreign.VersionID); err != nil || got.VersionID != foreign.VersionID {
		t.Fatalf("another installation's object: %v", err)
	}
	if in, _ := e.ret.GetIntent(retention.KindSegment, seg.ID); in == nil || in.State != contract.IntentDone {
		t.Fatalf("segment intent %+v", in)
	}
	// Derived history: projections go, a minimal tombstone stays.
	e.advance(31 * 24 * time.Hour)
	e.st.Update(func(tx *store.Tx) error {
		return work.Enqueue(tx, retention.Queue, work.LaneBulk, "t:demo-web", e.now(), nil)
	})
	e.run()
	for id := range bodies {
		if _, found, _ := e.st.Observation(id); found {
			t.Fatal("projection survived the derived period")
		}
		var tomb *store.Tombstone
		e.st.View(func(tx *store.Tx) error { tomb, _ = tx.RecordTombstone(id); return nil })
		if tomb == nil || tomb.DerivedExpiredAt == nil || tomb.Target != "demo-web" || tomb.Reason == "" {
			t.Fatalf("tombstone %+v", tomb)
		}
	}
	// Repeated passes and a restart change nothing more.
	e.reopen()
	e.advance(time.Hour)
	e.run()
	if !e.versions()["seg/sg_predecessorxxxxxxxxxxxxxx.dsa@"+stray.VersionID] {
		t.Fatal("a later pass deleted a foreign object")
	}
}

func firstKey(m map[string][]byte) string {
	for k := range m {
		return k
	}
	return ""
}

// E03-A27 (SC-10): a hold committed before dispatch cancels the planned
// deletion; a hold after dispatch is answered too_late with the intent's
// true state; pending archive state and readers postpone deletion; the
// order survives a restart.
func TestHoldsReadersAndPendingArchive(t *testing.T) {
	e := newEnv(t)
	held := e.commit("/held", []byte("held body"))
	late := e.commit("/late", []byte("late body"))
	read := e.commit("/read", []byte("read body"))
	pending := e.commit("/pending", []byte("pending body"))
	// Only the first three are archived; the last stays pending.
	e.st.Update(func(tx *store.Tx) error {
		it, _ := work.Get(tx, archive.QueueRecords, pending)
		return work.Defer(tx, *it, e.now().Add(1000*time.Hour), it.Payload)
	})
	e.archiveAll()
	spec := e.spec(time.Hour, 1000*time.Hour)
	e.apply(spec)
	e.advance(2 * time.Hour)
	// Plan without dispatching: a hold now cancels the planned intent.
	l, _ := work.Acquire(e.st, retention.LeaseName, "retention-test", time.Hour)
	_ = l
	h, err := e.ret.PlaceHold(e.custody, contract.HoldRequest{Target: "demo-web", EvidenceIDs: []string{held}, Reason: "investigation", IdempotencyKey: "hold-key-0001"})
	if err != nil || h.Records[0].Outcome != "held" {
		t.Fatalf("hold before expiry: %+v %v", h, err)
	}
	// A reader holds one body open across the pass.
	body, err := e.st.OpenBody(read, contract.PartRequestBody)
	if err != nil {
		t.Fatal(err)
	}
	e.run()
	if err := e.readErr(held); err != nil {
		t.Fatalf("held record: %v", err)
	}
	if err := e.readErr(pending); err != nil {
		t.Fatalf("archive-pending record: %v", err)
	}
	if err := e.readErr(late); !errors.Is(err, store.ErrExpired) {
		t.Fatalf("unprotected record: %v", err)
	}
	// The open reader still reads its verified bytes; the file removal
	// waits for it.
	data, err := io.ReadAll(body)
	body.Close()
	if err != nil || string(data) != "read body" {
		t.Fatalf("reader during expiry: %q %v", data, err)
	}
	in, _ := e.ret.GetIntent(retention.KindRaw, read)
	if in == nil || in.State != contract.IntentDispatched || len(in.Blobs) != 1 {
		t.Fatalf("intent under a reader %+v", in)
	}
	// A hold after dispatch is too late, and says so.
	h2, err := e.ret.PlaceHold(e.custody, contract.HoldRequest{Target: "demo-web", EvidenceIDs: []string{read, late}, Reason: "too late", IdempotencyKey: "hold-key-0002"})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range h2.Records {
		if r.Outcome != "too_late" || r.IntentID == "" {
			t.Fatalf("late hold %+v", r)
		}
	}
	// Restart: the dispatched intent finishes now that the reader is gone.
	e.reopen()
	e.advance(2 * time.Minute)
	e.st.Update(func(tx *store.Tx) error {
		return work.Enqueue(tx, retention.Queue, work.LaneBulk, "t:demo-web", e.now(), nil)
	})
	e.run()
	if in, _ := e.ret.GetIntent(retention.KindRaw, read); in == nil || in.State != contract.IntentDone {
		t.Fatalf("intent after restart %+v", in)
	}
	// The same idempotency key returns the same hold.
	again, _ := e.ret.PlaceHold(e.custody, contract.HoldRequest{Target: "demo-web", EvidenceIDs: []string{held}, Reason: "investigation", IdempotencyKey: "hold-key-0001"})
	if again.HoldID != h.HoldID {
		t.Fatal("hold idempotency")
	}
	// Releasing the hold makes the record eligible; it then expires.
	if _, err := e.ret.ReleaseHold(e.custody, h.HoldID, contract.ReleaseHoldRequest{Reason: "closed"}); err != nil {
		t.Fatal(err)
	}
	e.run()
	if err := e.readErr(held); !errors.Is(err, store.ErrExpired) {
		t.Fatalf("released record: %v", err)
	}
	// The pending record expires only after its archive commitment.
	e.st.Update(func(tx *store.Tx) error {
		it, _ := work.Get(tx, archive.QueueRecords, pending)
		return work.Defer(tx, *it, e.now(), it.Payload)
	})
	e.archiveAll()
	e.st.Update(func(tx *store.Tx) error {
		return work.Enqueue(tx, retention.Queue, work.LaneBulk, "t:demo-web", e.now(), nil)
	})
	e.run()
	if err := e.readErr(pending); !errors.Is(err, store.ErrExpired) {
		t.Fatalf("committed record after its period: %v", err)
	}
}

// E03-A28 (SC-10): a locked or denied version leaves the deletion blocked
// and visible, never done; drift in bucket configuration refuses plans.
func TestLockedDeniedAndDrift(t *testing.T) {
	e := newEnv(t)
	id := e.commit("/locked", []byte("locked body"))
	e.archiveAll()
	seg := e.segmentOf(id)
	until := e.now().Add(1000 * time.Hour)
	if err := e.control.Do("POST", "/__fixture/lock", map[string]any{"bucket": "archive", "key": inst + "/" + seg.ObjectKey, "version": seg.VersionID, "until": until}, nil); err != nil {
		t.Fatal(err)
	}
	e.apply(e.spec(time.Hour, 1000*time.Hour))
	e.advance(2 * time.Hour)
	e.run()
	in, _ := e.ret.GetIntent(retention.KindSegment, seg.ID)
	if in == nil || in.State != contract.IntentBlocked || !strings.Contains(in.Reason, "locked") {
		t.Fatalf("locked version intent %+v", in)
	}
	if !e.versions()[seg.ObjectKey+"@"+seg.VersionID] {
		t.Fatal("a locked version was deleted")
	}
	pol, err := e.ret.Policy(e.custody, "demo-web")
	if err != nil || pol.Status.Blocked != 1 || len(pol.Status.Reasons) != 1 {
		t.Fatalf("policy status %+v %v", pol.Status, err)
	}
	// Without deleter permission: blocked as well.
	e.arch.Deleter = e.reader
	e.advance(2 * time.Minute)
	e.run()
	if in, _ := e.ret.GetIntent(retention.KindSegment, seg.ID); in.State != contract.IntentBlocked {
		t.Fatalf("denied deletion %+v", in)
	}
	// Drift: a lifecycle rule that expires archive versions before the
	// policy's raw period, or suspended versioning, refuses the plan.
	if err := e.control.Do("POST", "/__fixture/lifecycle", map[string]any{"bucket": "archive", "rules": []map[string]any{{"id": "short", "prefix": inst + "/", "expiration_days": 1}}}, nil); err != nil {
		t.Fatal(err)
	}
	if p := e.plan(e.spec(7*24*time.Hour, 30*24*time.Hour)); p.State != "refused" {
		t.Fatalf("plan under a shorter lifecycle rule %+v", p)
	}
	e.control.Do("POST", "/__fixture/lifecycle", map[string]any{"bucket": "archive", "rules": []map[string]any{}}, nil)
	if err := e.control.Do("POST", "/__fixture/versioning", map[string]any{"bucket": "archive", "status": "Suspended"}, nil); err != nil {
		t.Fatal(err)
	}
	if p := e.plan(e.spec(7*24*time.Hour, 30*24*time.Hour)); p.State != "refused" {
		t.Fatalf("plan under suspended versioning %+v", p)
	}
}

// E03-A27 (SC-10): holds racing retention passes never report absent bytes
// as protected: every record a hold answered "held" stays readable, and
// every expired record's hold outcomes were too_late.
func TestConcurrentHoldsNeverClaimAbsentBytes(t *testing.T) {
	e := newEnv(t)
	var ids []string
	for i := 0; i < 48; i++ {
		ids = append(ids, e.commit(fmt.Sprintf("/race/%d", i), []byte(fmt.Sprintf("race body %d", i))))
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, 1000*time.Hour))
	e.advance(2 * time.Hour)
	l, err := work.Acquire(e.st, retention.LeaseName, "retention-test", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Exercise a hold after planning and before dispatch on one record;
	// the other hold requests still race ongoing retention passes.
	var boundary []contract.HoldOutcome
	var boundaryErr error
	var boundaryReached bool
	e.ret.Faults = &retention.Faults{BeforeDispatch: func() error {
		if boundaryReached {
			return nil
		}
		boundaryReached = true
		intent, err := e.ret.GetIntent(retention.KindRaw, ids[0])
		if err != nil || intent == nil || intent.State != contract.IntentPlanned {
			boundaryErr = fmt.Errorf("held-record deletion did not reach its planned state: %+v %v", intent, err)
			return boundaryErr
		}
		hold, err := e.ret.PlaceHold(e.custody, contract.HoldRequest{Target: "demo-web", EvidenceIDs: []string{ids[0]}, Reason: "race", IdempotencyKey: "race-hold-0000"})
		boundaryErr = err
		if err == nil {
			boundary = hold.Records
		}
		return err
	}}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			var items []work.Item
			e.st.View(func(tx *store.Tx) error { items, _ = work.Due(tx, retention.Queue, e.now(), 64); return nil })
			for _, it := range items {
				e.ret.Handle(ctx, l, it)
			}
			e.st.Update(func(tx *store.Tx) error {
				return work.Enqueue(tx, retention.Queue, work.LaneBulk, "t:demo-web", e.now(), nil)
			})
		}
	}()
	// Holds arrive one record at a time while passes run; every fourth
	// record is never held.
	outcomes := make([][]contract.HoldOutcome, 8)
	errs := make([]error, 8)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := g; i < len(ids); i += 8 {
				if i == 0 || i%4 == 3 {
					continue
				}
				h, err := e.ret.PlaceHold(e.custody, contract.HoldRequest{Target: "demo-web", EvidenceIDs: []string{ids[i]}, Reason: "race", IdempotencyKey: fmt.Sprintf("race-hold-%04d", i)})
				if err != nil {
					errs[g] = err
					return
				}
				outcomes[g] = append(outcomes[g], h.Records...)
				time.Sleep(time.Duration(i%5) * time.Millisecond)
			}
		}(g)
	}
	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()
	e.ret.Faults = nil
	if !boundaryReached || boundaryErr != nil || len(boundary) != 1 || boundary[0].EvidenceID != ids[0] || boundary[0].Outcome != "held" {
		t.Fatalf("planned deletion was not exercised against a hold: %+v %v", boundary, boundaryErr)
	}
	outcomes[0] = append(outcomes[0], boundary...)
	e.st.Update(func(tx *store.Tx) error {
		return work.Enqueue(tx, retention.Queue, work.LaneBulk, "t:demo-web", e.now(), nil)
	})
	e.run()
	heldByHold := map[string]bool{}
	tooLate := map[string]bool{}
	for g, rs := range outcomes {
		if errs[g] != nil {
			t.Fatalf("hold %d: %v", g, errs[g])
		}
		for _, r := range rs {
			if r.Outcome == "held" {
				heldByHold[r.EvidenceID] = true
			} else {
				tooLate[r.EvidenceID] = true
			}
		}
	}
	expired := 0
	for _, id := range ids {
		err := e.readErr(id)
		switch {
		case errors.Is(err, store.ErrExpired):
			expired++
			if heldByHold[id] {
				t.Fatalf("%s was reported held but expired", id)
			}
		case err != nil:
			t.Fatalf("%s: %v", id, err)
		default:
			if tooLate[id] && !heldByHold[id] {
				t.Fatalf("%s was answered too_late but is readable", id)
			}
		}
	}
	t.Logf("%d of %d records expired; %d held, %d answered too_late", expired, len(ids), len(heldByHold), len(tooLate))
	// Every never-held record expired; whether a given hold won or lost
	// its race varies (too_late is shown deterministically in
	// TestHoldsReadersAndPendingArchive).
	if expired < len(ids)/4 || len(heldByHold) == 0 {
		t.Fatal("the race did not exercise expiry and holds")
	}
}

// E03-A27 (SC-10): a hold committed between planning and dispatch (a crash
// window) cancels the planned deletion; the next pass defers the record
// and expires the others.
func TestHoldCancelsPlannedDeletion(t *testing.T) {
	e := newEnv(t)
	x := e.commit("/x", []byte("x body"))
	y := e.commit("/y", []byte("y body"))
	e.archiveAll()
	e.apply(e.spec(time.Hour, 1000*time.Hour))
	e.advance(2 * time.Hour)
	crash := errors.New("crash before dispatch")
	e.ret.Faults = &retention.Faults{BeforeDispatch: func() error { return crash }}
	e.run()
	in, _ := e.ret.GetIntent(retention.KindRaw, x)
	if in == nil || in.State != contract.IntentPlanned {
		t.Fatalf("planned intent %+v", in)
	}
	h, err := e.ret.PlaceHold(e.custody, contract.HoldRequest{Target: "demo-web", EvidenceIDs: []string{x}, Reason: "between plan and dispatch", IdempotencyKey: "hold-key-plan"})
	if err != nil || h.Records[0].Outcome != "held" {
		t.Fatalf("hold %+v %v", h, err)
	}
	if in, _ := e.ret.GetIntent(retention.KindRaw, x); in.State != contract.IntentCancelled {
		t.Fatalf("intent after the hold %+v", in)
	}
	e.ret.Faults = nil
	e.reopen()
	e.advance(2 * time.Minute)
	e.st.Update(func(tx *store.Tx) error {
		return work.Enqueue(tx, retention.Queue, work.LaneBulk, "t:demo-web", e.now(), nil)
	})
	e.run()
	if err := e.readErr(x); err != nil {
		t.Fatalf("held record: %v", err)
	}
	if err := e.readErr(y); !errors.Is(err, store.ErrExpired) {
		t.Fatalf("unheld record: %v", err)
	}
	// Released, it is planned again and expires.
	if _, err := e.ret.ReleaseHold(e.custody, h.HoldID, contract.ReleaseHoldRequest{Reason: "closed"}); err != nil {
		t.Fatal(err)
	}
	e.run()
	if err := e.readErr(x); !errors.Is(err, store.ErrExpired) {
		t.Fatalf("released record: %v", err)
	}
}

// A pass's deletions share their commits: expiring hundreds of records
// takes a handful of write transactions, not two or three per record
// (KS-19 Q-01: per-record commits kept retention below sensor ingest).
func TestDeletionsShareCommits(t *testing.T) {
	e := newEnv(t)
	const n = 250 // one pass (passBatch is 256)
	var ids []string
	for i := 0; i < n; i++ {
		ids = append(ids, e.commit(fmt.Sprintf("/batch/%d", i), []byte("x")))
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	before := e.st.Commits()
	e.run()
	commits := e.st.Commits() - before
	for _, id := range ids {
		if err := e.readErr(id); err == nil {
			t.Fatalf("%s survived its retention period", id)
		}
	}
	t.Logf("%d records expired with %d commits", n, commits)
	if commits > n/10 {
		t.Fatalf("%d records took %d commits", n, commits)
	}
}

// Found in KS-19 (Q-01): on PostgreSQL every point read is a round trip
// inside the catalog's single writer, and expiring a record cost about 35
// of them, so retention fell far behind sensor ingest. A pass reads its
// batch's rows together, so the round trips per expired record stay well
// below one. bbolt reads are local and unbatched (only logged here).
func TestDeletionsBatchTheirReads(t *testing.T) {
	e := newEnv(t)
	const n = 250 // one pass (passBatch is 256)
	var ids []string
	for i := 0; i < n; i++ {
		ids = append(ids, e.commit(fmt.Sprintf("/reads/%d", i), []byte("x")))
	}
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.ret.Budget = time.Hour // full batches whatever the machine's load: the counts below are per batch
	reads, writes, commits, held := e.st.BackendReads(), e.st.BackendWrites(), e.st.Commits(), e.st.WriterTime()
	start := time.Now()
	e.run()
	elapsed := time.Since(start)
	reads, writes, commits, held = e.st.BackendReads()-reads, e.st.BackendWrites()-writes, e.st.Commits()-commits, e.st.WriterTime()-held
	for _, id := range ids {
		if err := e.readErr(id); err == nil {
			t.Fatalf("%s survived its retention period", id)
		}
	}
	st := e.ret.Stats()
	t.Logf("%d records expired (raw %d, derived %d): %d backend reads (%.1f per record), %d keys written (%.1f per record), %d intent rows, %d commits (%d retention), writer held %v (max %v), %v (%.0f records/s)",
		n, st.RawExpired, st.DerivedExpired, reads, float64(reads)/n, writes, float64(writes)/n, st.IntentRows, commits, st.Transactions, held.Round(time.Millisecond), st.MaxHold.Round(time.Millisecond),
		elapsed.Round(time.Millisecond), n/elapsed.Seconds())
	if st.RawExpired != n || st.DerivedExpired != n {
		t.Fatalf("expired raw %d, derived %d of %d", st.RawExpired, st.DerivedExpired, n)
	}
	if e.dsn != "" && reads > n {
		t.Fatalf("%d records took %d backend reads", n, reads)
	}
	// A record with a blob file is planned, dispatched and done, and its
	// derived data expires in the transaction that marks it done: four
	// intent rows (KS-19 Q-01; five before).
	if st.IntentRows > 4*n+8 || commits > 16 {
		t.Fatalf("%d records took %d intent rows and %d commits", n, st.IntentRows, commits)
	}
}

// KS-19 Q-01: a record with nothing outside the catalog to delete (its
// body kept in the catalog, as the gateway's batches keep small bodies,
// and every sensor record) completes raw and derived expiry in the
// checked transaction that selects it: its raw and derived intents are
// created done (no planned or dispatched steps), both marked catalog-only
// under the authorizing policy revision.
func TestCatalogOnlyExpiryCompletesInItsCheckedTransaction(t *testing.T) {
	e := newEnv(t)
	const n = 250
	var ids []string
	for i := 0; i < n; i++ {
		ids = append(ids, e.commitInline(fmt.Sprintf("/inline/%d", i), []byte("small body")))
	}
	e.archiveAll()
	pol := e.apply(e.spec(time.Hour, time.Hour))
	e.advance(2 * time.Hour)
	e.ret.Budget = time.Hour // full batches whatever the machine's load
	reads, writes, commits := e.st.BackendReads(), e.st.BackendWrites(), e.st.Commits()
	e.run()
	reads, writes, commits = e.st.BackendReads()-reads, e.st.BackendWrites()-writes, e.st.Commits()-commits
	st := e.ret.Stats()
	t.Logf("%d catalog-only records expired (raw %d, derived %d): %d backend reads, %d keys written (%.1f per record), %d intent rows, %d commits, writer held %v (max %v)",
		n, st.RawExpired, st.DerivedExpired, reads, writes, float64(writes)/n, st.IntentRows, commits, st.WriterTime.Round(time.Millisecond), st.MaxHold.Round(time.Millisecond))
	if st.RawExpired != n || st.DerivedExpired != n {
		t.Fatalf("expired raw %d, derived %d of %d", st.RawExpired, st.DerivedExpired, n)
	}
	for _, id := range ids {
		if err := e.readErr(id); err == nil {
			t.Fatalf("%s survived its retention period", id)
		}
		for _, kind := range []string{retention.KindRaw, retention.KindDerived} {
			in, err := e.ret.GetIntent(kind, id)
			if err != nil || in == nil || in.State != contract.IntentDone || !in.CatalogOnly || in.Policy != pol.Revision || len(in.Blobs) != 0 {
				t.Fatalf("%s intent of %s: %+v %v", kind, id, in, err)
			}
		}
	}
	if st.IntentRows > 2*n+8 || commits > 16 {
		t.Fatalf("%d records took %d intent rows and %d commits", n, st.IntentRows, commits)
	}
	if e.dsn != "" && reads > n {
		t.Fatalf("%d records took %d backend reads", n, reads)
	}
}

func TestRetentionSchedulesTheNextEligibilityInsteadOfSleepingAMinute(t *testing.T) {
	e := newEnv(t)
	at := e.now()
	first := e.commitInline("/scheduler/first", []byte("body"))
	e.advance(5 * time.Second)
	second := e.commitInline("/scheduler/second", []byte("body"))
	e.archiveAll()
	e.apply(e.spec(time.Hour, time.Hour))
	e.advance(at.Add(time.Hour).Sub(e.now()))
	lease, err := work.Acquire(e.st, retention.LeaseName, "schedule-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	item := func() *work.Item {
		var it *work.Item
		if err := e.st.View(func(tx *store.Tx) error {
			var err error
			it, err = work.Get(tx, retention.Queue, "t:demo-web")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if it == nil {
			t.Fatal("missing target work")
		}
		return it
	}
	if err := e.ret.Handle(ctx, lease, *item()); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(e.readErr(first), store.ErrExpired) {
		t.Fatal("first record did not expire")
	}
	next := item()
	if next.DueAt.After(at.Add(time.Hour+5*time.Second)) || !next.DueAt.After(e.now()) {
		t.Fatalf("next expiry is in five seconds, work rescheduled to %s from %s", next.DueAt, e.now())
	}
	if err := e.readErr(second); err != nil {
		t.Fatalf("second record expired early: %v", err)
	}
	e.advance(5 * time.Second)
	if err := e.ret.Handle(ctx, lease, *item()); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(e.readErr(second), store.ErrExpired) {
		t.Fatal("second record did not expire at its due time")
	}
	next = item()
	if !next.DueAt.Equal(e.now().Add(e.ret.Interval)) {
		t.Fatalf("idle target did not keep its ordinary interval: %s", next.DueAt)
	}
}
