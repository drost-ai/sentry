//go:build awsqual

// The E03 SC-17 provider qualification against real Amazon S3 and AWS KMS.
// It compiles only with the awsqual build tag, and runs only through
// scripts/qualify-aws-provider.sh: with a complete, confirmed authorization
// against AWS (docs/aws-environment-plan.md), or as a local rehearsal
// against the test-only S3/KMS fixture (SENTRY_AWS_QUALIFICATION_REHEARSAL=1),
// which calls no AWS API. Every object it writes is under
// bucket/<prefix><run-id>/; every request goes through the run's meter,
// which refuses requests beyond the spend ceiling, the run window or the
// request cap; its last step deletes the run's versions with the retention
// deleter role and lists the prefix empty with the observer role.
package awsqual_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/drost-ai/sentry/internal/archive"
	"github.com/drost-ai/sentry/internal/archive/objstore"
	"github.com/drost-ai/sentry/internal/archive/objstore/objstoretest"
	authn "github.com/drost-ai/sentry/internal/auth"
	"github.com/drost-ai/sentry/internal/awsconf"
	"github.com/drost-ai/sentry/internal/awsqual"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/drost-ai/sentry/internal/ingest"
	"github.com/drost-ai/sentry/internal/keys"
	"github.com/drost-ai/sentry/internal/keys/awskms"
	"github.com/drost-ai/sentry/internal/preserve"
	"github.com/drost-ai/sentry/internal/retention"
	"github.com/drost-ai/sentry/internal/seal"
	"github.com/drost-ai/sentry/internal/store"
	"github.com/drost-ai/sentry/internal/work"
)

type authorization struct {
	AccountID       string  `json:"account_id"`
	Region          string  `json:"region"`
	Bucket          string  `json:"bucket"`
	Prefix          string  `json:"prefix"`
	KMSKeyARN       string  `json:"kms_key_arn"`
	DeniedKMSKeyARN string  `json:"denied_kms_key_arn"`
	WriterRoleARN   string  `json:"writer_role_arn"`
	ReaderRoleARN   string  `json:"reader_role_arn"`
	DeleterRoleARN  string  `json:"deleter_role_arn"`
	ObserverRoleARN string  `json:"observer_role_arn"`
	SpendCeilingUSD float64 `json:"spend_ceiling_usd"`
	WindowEnd       string  `json:"window_end"`
}

// installation is the encryption-context value the IAM policies require
// (docs/aws-environment-plan.md section 2).
const installation = "sentry-e03-qual"

// Roles.
const (
	writer   = "writer"
	reader   = "reader"
	deleter  = "deleter"
	observer = "observer"
)

var (
	ctx    = context.Background()
	auth   authorization
	runID  string
	report string
	meter  *awsqual.Meter
	// rehearsal is the local fixture's endpoint and per-role credential
	// files ("" against AWS).
	rehearsal   string
	credentials = map[string]string{}
)

func TestMain(m *testing.M) {
	runID, report = os.Getenv("SENTRY_AWS_QUALIFICATION_RUN"), os.Getenv("SENTRY_AWS_QUALIFICATION_REPORT")
	if runID == "" {
		fmt.Fprintln(os.Stderr, "awsqual runs only through scripts/qualify-aws-provider.sh")
		os.Exit(2)
	}
	var stop func()
	if os.Getenv("SENTRY_AWS_QUALIFICATION_REHEARSAL") == "1" {
		var err error
		if stop, err = startRehearsal(); err != nil {
			fmt.Fprintln(os.Stderr, "rehearsal:", err)
			os.Exit(2)
		}
	} else {
		data, err := os.ReadFile(os.Getenv("SENTRY_AWS_QUALIFICATION_AUTH"))
		if err == nil {
			err = json.Unmarshal(data, &auth)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "awsqual needs a confirmed authorization (SENTRY_AWS_QUALIFICATION_AUTH):", err)
			os.Exit(2)
		}
	}
	end, err := time.Parse(time.RFC3339, auth.WindowEnd)
	if err != nil {
		fmt.Fprintln(os.Stderr, "window_end:", err)
		os.Exit(2)
	}
	prices, err := pricesFromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	meter = &awsqual.Meter{Prices: prices, CeilingUSD: auth.SpendCeilingUSD, WindowEnd: end, MaxRequests: 20000}
	code := m.Run()
	// From here requests are cleanup: never refused, so a run stopped at a
	// bound still records what it wrote and removes it.
	meter.Cleanup()
	// Every version the run wrote, listed with the observer role before
	// cleanup.
	if vs, err := list(observer); err == nil {
		record("owned-resources", map[string]any{"prefix": prefix(""), "versions": vs})
	} else {
		fmt.Fprintln(os.Stderr, "owned-resource listing:", err)
		code = 1
	}
	if code != 0 && os.Getenv("SENTRY_AWS_QUALIFICATION_STATE_ROOT") != "" {
		// Live qualification failures need their exact versions and local
		// keys/catalog for diagnosis. Keep only this owned run's data;
		// account/budget ownership and later explicit cleanup remain required.
		record("failure-retained", map[string]any{"prefix": prefix(""), "state_root": os.Getenv("SENTRY_AWS_QUALIFICATION_STATE_ROOT"), "automatic_object_cleanup": false})
		fmt.Fprintln(os.Stderr, "FAILURE_STATE_RETAINED: owned run prefix and private local state kept")
	} else if err := cleanup(); err != nil {
		fmt.Fprintln(os.Stderr, "CLEANUP FAILED:", err)
		code = 1
	} else {
		meter.Emptied()
	}
	rep := meter.Report()
	record("costs", rep)
	fmt.Fprintf(os.Stderr, "metered requests %v; estimated USD %.6f of a USD %g ceiling; refused %d\n", rep.Requests, rep.EstimatedUSD, rep.CeilingUSD, len(rep.Refused))
	if stop != nil {
		stop()
	}
	os.Exit(code)
}

func pricesFromEnv() (awsqual.Prices, error) {
	var p awsqual.Prices
	for name, dst := range map[string]*float64{"PUT_PER_1000": &p.PutPer1000, "GET_PER_1000": &p.GetPer1000, "GB_MONTH": &p.GBMonth, "KMS_PER_10000": &p.KMSPer10000} {
		v, err := strconv.ParseFloat(os.Getenv("SENTRY_AWS_PRICE_"+name), 64)
		if err != nil {
			return p, fmt.Errorf("SENTRY_AWS_PRICE_%s must be the unit price in USD (runner flag --price-%s)", name, strings.ReplaceAll(strings.ToLower(name), "_", "-"))
		}
		*dst = v
	}
	return p, p.Valid()
}

// startRehearsal serves the test-only S3/KMS fixture with a bucket, keys
// and four credentials that mirror the plan's IAM policies, and a
// synthetic authorization for it. No AWS API is called.
func startRehearsal() (func(), error) {
	dir, err := os.MkdirTemp("", "awsqual-rehearsal-")
	if err != nil {
		return nil, err
	}
	const p = "sentry-e03-qual/"
	key, denied := "arn:aws:kms:us-test-1:000000000000:key/archive-qual", "arn:aws:kms:us-test-1:000000000000:key/denied-qual"
	auth = authorization{AccountID: "000000000000", Region: "us-test-1", Bucket: "drost-sentry-e03-rehearsal", Prefix: p, KMSKeyARN: key, DeniedKMSKeyARN: denied,
		WriterRoleARN: "arn:aws:iam::000000000000:role/qual-writer", ReaderRoleARN: "arn:aws:iam::000000000000:role/qual-reader",
		DeleterRoleARN: "arn:aws:iam::000000000000:role/qual-deleter", ObserverRoleARN: "arn:aws:iam::000000000000:role/qual-observer",
		SpendCeilingUSD: 5, WindowEnd: time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)}
	// A rehearsal may lower the ceiling to show a bounded run end to end.
	if v, err := strconv.ParseFloat(os.Getenv("SENTRY_AWS_QUALIFICATION_REHEARSAL_CEILING"), 64); err == nil {
		auth.SpendCeilingUSD = v
	}
	writes := []string{p + "*/seg/*", p + "*/manifests/*", p + "*/preserved/*", p + "*/preserved-manifests/*"}
	scope := map[string]string{"installation": installation}
	creds := []fixture.ObjectStoreCredential{
		{AccessKey: "AKIAQUALWRITER", SecretKey: "writer-secret", Prefix: p, KMSKeys: []string{key}, RequireContext: scope,
			Allow: []string{"s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts", "s3:GetObject", "s3:GetObjectVersion",
				"s3:ListBucketVersions", "s3:ListBucketMultipartUploads", "s3:ListBucket", "s3:GetBucketVersioning", "s3:GetLifecycleConfiguration",
				"s3:GetBucketObjectLockConfiguration", "s3:GetEncryptionConfiguration", "kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"},
			Resources: map[string][]string{"s3:PutObject": writes, "s3:AbortMultipartUpload": writes, "s3:ListMultipartUploadParts": writes}},
		{AccessKey: "AKIAQUALREADER", SecretKey: "reader-secret", Prefix: p, KMSKeys: []string{key}, RequireContext: scope,
			Allow: []string{"s3:GetObject", "s3:GetObjectVersion", "s3:ListBucketVersions", "kms:Decrypt"}},
		{AccessKey: "AKIAQUALDELETER", SecretKey: "deleter-secret", Prefix: p, Allow: []string{"s3:DeleteObjectVersion", "s3:ListBucketVersions"}},
		{AccessKey: "AKIAQUALOBSERVER", SecretKey: "observer-secret", Prefix: p, Allow: []string{"s3:ListBucketVersions"}},
	}
	os.WriteFile(filepath.Join(dir, "admin"), []byte("rehearsal-admin-token-0000000"), 0o600)
	bucket := fixture.ObjectStoreBucket{Name: auth.Bucket, Versioning: "Enabled"}
	if os.Getenv("SENTRY_AWS_QUALIFICATION_OWNER_CASE") == "object-lock" {
		bucket.ObjectLock = true
		bucket.DefaultRetention = &fixture.ObjectStoreDefaultRetention{Mode: "GOVERNANCE", Days: 1}
	}
	fx, err := fixture.NewObjectStore(fixture.ObjectStoreConfig{Format: fixture.ObjectStoreFormat, Region: auth.Region,
		Buckets: []fixture.ObjectStoreBucket{bucket}, Credentials: creds,
		KMSKeys: []fixture.ObjectStoreKMSKey{{ARN: key, Enabled: true}, {ARN: denied, Enabled: true}}, AdminTokenFile: filepath.Join(dir, "admin")})
	if err != nil {
		return nil, err
	}
	srv := httptest.NewServer(fx)
	rehearsal = srv.URL
	for i, role := range []string{writer, reader, deleter, observer} {
		path := filepath.Join(dir, role+".json")
		data, _ := json.Marshal(map[string]string{"access_key_id": creds[i].AccessKey, "secret_access_key": creds[i].SecretKey})
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return nil, err
		}
		credentials[role] = path
	}
	return func() { srv.Close(); os.RemoveAll(dir) }, nil
}

// prefix is this run's object prefix inside the authorized prefix.
func prefix(sub string) string { return auth.Prefix + runID + "/" + sub }

func roleARN(role string) string {
	return map[string]string{writer: auth.WriterRoleARN, reader: auth.ReaderRoleARN, deleter: auth.DeleterRoleARN, observer: auth.ObserverRoleARN}[role]
}

func config(role string) (aws.Config, error) {
	s := awsconf.Settings{Region: auth.Region, CredentialsFrom: awsconf.SourceDefault, RoleARN: roleARN(role)}
	if rehearsal != "" {
		s = awsconf.Settings{Region: auth.Region, Endpoint: rehearsal, CredentialsFrom: awsconf.SourceStaticFile, CredentialsFile: credentials[role]}
	}
	return awsconf.Load(ctx, s, &http.Client{Timeout: 5 * time.Minute, Transport: meter.Transport(role, nil)})
}

func mustConfig(t testing.TB, role string) aws.Config {
	t.Helper()
	c, err := config(role)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func s3Store(t testing.TB, role, sub string) objstore.Store {
	t.Helper()
	return objstore.NewS3(mustConfig(t, role), auth.Bucket, prefix(sub), rehearsal)
}

func kms(t testing.TB, role, key string) keys.Provider {
	t.Helper()
	p, err := awskms.New(mustConfig(t, role), key, rehearsal)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func record(name string, v any) {
	if report == "" {
		return
	}
	data, _ := json.MarshalIndent(v, "", "  ")
	os.WriteFile(filepath.Join(report, name+".json"), append(data, '\n'), 0o600)
}

// list lists the run prefix's versions with role.
func list(role string) ([]string, error) {
	cfg, err := config(role)
	if err != nil {
		return nil, err
	}
	vs, err := objstore.NewS3(cfg, auth.Bucket, prefix(""), rehearsal).ListVersions(ctx, "")
	var out []string
	for _, v := range vs {
		out = append(out, v.Key+"@"+v.VersionID)
	}
	sort.Strings(out)
	return out, err
}

// E03-A43: the shared object-store contract (conditional create, exact
// versions, checksums, multipart, ranged reads, role separation) holds on
// Amazon S3 with the least-privilege roles.
func TestObjectStoreContractOnS3(t *testing.T) {
	n := 0
	objstoretest.Run(t, func(t *testing.T) objstoretest.Roles {
		n++
		sub := fmt.Sprintf("conformance-%d/", n)
		return objstoretest.Roles{Writer: s3Store(t, writer, sub), Reader: s3Store(t, reader, sub), Deleter: s3Store(t, deleter, sub)}
	})
}

// E03-A43: bucket preflight reports versioning, lifecycle and lock
// settings; the authorized bucket is compatible.
func TestBucketPreflight(t *testing.T) {
	rep, err := s3Store(t, writer, "").Preflight(ctx)
	if err != nil {
		t.Fatal(err)
	}
	problems := archive.CheckBucket(rep, prefix(""))
	record("preflight", map[string]any{"report": rep, "problems": problems})
	if len(problems) > 0 {
		t.Fatalf("the authorized bucket is incompatible: %v", problems)
	}
}

// E03-A43/A44: KMS data keys are bound to their context; the reader role
// can only decrypt; a key the roles may not use is key_unavailable, and
// the authorized key keeps working.
func TestKMSKeysAndDenial(t *testing.T) {
	b := keys.Binding{Installation: installation, Target: "qual", Class: "routine", Unit: runID, Format: "drost.sentry.archive-segment.v1"}
	w := kms(t, writer, auth.KMSKeyARN)
	dek, wrapped, err := w.GenerateDataKey(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := kms(t, reader, auth.KMSKeyARN).Unwrap(ctx, wrapped, b)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("reader unwrap: %v", err)
	}
	other := b
	other.Unit = runID + "-other"
	if _, err := w.Unwrap(ctx, wrapped, other); err == nil {
		t.Fatal("a data key unwrapped under another binding")
	}
	if _, _, err := kms(t, reader, auth.KMSKeyARN).GenerateDataKey(ctx, b); !keys.IsUnavailable(err) {
		t.Fatalf("reader generating a data key: %v", err)
	}
	if _, _, err := kms(t, writer, auth.DeniedKMSKeyARN).GenerateDataKey(ctx, b); !keys.IsUnavailable(err) {
		t.Fatalf("denied key: %v", err)
	}
	if _, _, err := w.GenerateDataKey(ctx, b); err != nil {
		t.Fatalf("the authorized key after a denial: %v", err)
	}
	record("kms", map[string]string{"result": "context-bound data keys; reader decrypt-only; denied key key_unavailable; authorized key unaffected"})
}

// E03-A44: roles cannot step outside their authority: the writer cannot
// delete history or write outside its segment and manifest paths, the
// reader cannot write, the deleter and the observer cannot read. Every
// attempt stays inside the run prefix, so a permission broader than
// authorized can only create objects that cleanup removes; the test then
// fails and the observer's listing names them.
func TestRoleSeparation(t *testing.T) {
	w, r, d := s3Store(t, writer, "roles/"), s3Store(t, reader, "roles/"), s3Store(t, deleter, "roles/")
	o := s3Store(t, observer, "roles/")
	data := []byte("role separation " + runID)
	v, err := w.PutIfAbsent(ctx, "seg/obj", bytes.NewReader(data), int64(len(data)), objstore.Checksum(data))
	if err != nil {
		t.Fatal(err)
	}
	broad := []string{}
	if err := w.DeleteVersion(ctx, "seg/obj", v.VersionID); !errors.Is(err, objstore.ErrDenied) {
		broad = append(broad, fmt.Sprintf("writer deleting a version: %v", err))
	}
	if _, err := w.PutIfAbsent(ctx, "not-writable/x", bytes.NewReader(data), int64(len(data)), objstore.Checksum(data)); !errors.Is(err, objstore.ErrDenied) {
		broad = append(broad, fmt.Sprintf("writer outside seg/ and manifests/: %v", err))
	}
	if _, err := r.PutIfAbsent(ctx, "seg/other", bytes.NewReader(data), int64(len(data)), objstore.Checksum(data)); !errors.Is(err, objstore.ErrDenied) {
		broad = append(broad, fmt.Sprintf("reader writing: %v", err))
	}
	if _, err := d.GetRange(ctx, "seg/obj", v.VersionID, 0, 4); !errors.Is(err, objstore.ErrDenied) {
		broad = append(broad, fmt.Sprintf("deleter reading: %v", err))
	}
	if _, err := o.GetRange(ctx, "seg/obj", v.VersionID, 0, 4); !errors.Is(err, objstore.ErrDenied) {
		broad = append(broad, fmt.Sprintf("observer reading: %v", err))
	}
	if err := o.DeleteVersion(ctx, "seg/obj", v.VersionID); !errors.Is(err, objstore.ErrDenied) {
		broad = append(broad, fmt.Sprintf("observer deleting: %v", err))
	}
	vs, err := o.ListVersions(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for _, x := range vs {
		seen = append(seen, x.Key+"@"+x.VersionID)
	}
	record("roles", map[string]any{"object_version": v.VersionID, "versions_after": seen, "broader_than_authorized": broad})
	if len(broad) > 0 || len(vs) != 1 || vs[0].VersionID != v.VersionID {
		t.Fatalf("permissions broader than authorized %v; versions under roles/ %v", broad, seen)
	}
}

// pipeline is a platform store archiving to the run prefix: the archive
// writer and reader roles, the KMS archive key, and an optional
// preservation key ring (local) and retention deleter.
type pipeline struct {
	t        *testing.T
	sub      string
	dir      string
	st       *store.Store
	ing      *ingest.Service
	ar       *archive.Archiver
	ret      *retention.Service
	pv       *preserve.Service
	writer   objstore.Store
	reader   objstore.Store
	deleter  objstore.Store
	mu       sync.Mutex
	offset   time.Duration
	seq      uint64
	binding  store.ProducerBinding
	epoch    string
	custody  contract.Principal
	bodies   map[string][]byte
	receipts map[string]contract.RecordReceipt
}

func (p *pipeline) now() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return time.Now().UTC().Add(p.offset)
}

func (p *pipeline) advance(d time.Duration) { p.mu.Lock(); p.offset += d; p.mu.Unlock() }

func qualificationStateDir(t *testing.T) string {
	t.Helper()
	root := os.Getenv("SENTRY_AWS_QUALIFICATION_STATE_ROOT")
	if root == "" {
		return t.TempDir()
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != filepath.Join(filepath.Dir(report), "private-state") {
		t.Fatal("qualification state root must be the run's exact private-state directory")
	}
	if info, err := os.Lstat(root); err == nil && (!info.IsDir() || info.Mode().Perm()&0o077 != 0) {
		t.Fatal("qualification state root must be a private directory without symlinks")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(root, strings.ReplaceAll(t.Name(), "/", "-")+"-")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("retained private qualification state: %s", dir)
	return dir
}

func newPipeline(t *testing.T, sub string, cfg archive.Config) *pipeline {
	t.Helper()
	root := qualificationStateDir(t)
	p := &pipeline{t: t, sub: sub, dir: filepath.Join(root, "state"), epoch: "qualepoch00000000000aaaa", bodies: map[string][]byte{}, receipts: map[string]contract.RecordReceipt{},
		binding: store.ProducerBinding{Principal: "pr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Target: "qual-web", Producer: "gw-1"}}
	os.Mkdir(p.dir, 0o700)
	keyFile := filepath.Join(root, "platform.key")
	if _, err := seal.GenerateKeyFile(keyFile, "qualification"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(store.Options{Dir: p.dir, KeyFile: keyFile, Installation: installation, Clock: p.now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	p.st = st
	p.writer, p.reader, p.deleter = s3Store(t, writer, sub), s3Store(t, reader, sub), s3Store(t, deleter, sub)
	cfg.StagingDir = filepath.Join(p.dir, "archive-staging")
	if p.ar, err = archive.New(st, cfg, p.writer, p.reader, kms(t, writer, auth.KMSKeyARN), nil); err != nil {
		t.Fatal(err)
	}
	st.SetColdReader(archive.NewCold(st, p.reader, kms(t, reader, auth.KMSKeyARN)))
	ring := filepath.Join(root, "preservation-ring")
	keys.AddLocalKey(ring)
	pkeys, err := keys.OpenLocal(ring)
	if err != nil {
		t.Fatal(err)
	}
	st.SetPreservedReader(preserve.NewReader(st, p.reader, pkeys))
	p.ing = ingest.New(st, nil)
	p.ing.AddExtender(p.ar.Extend)
	p.ing.AddExtender(retention.Extend)
	if _, err := st.RegisterEpoch(p.binding, p.epoch); err != nil {
		t.Fatal(err)
	}
	p.ret = retention.New(st, &retention.Archive{Bucket: auth.Bucket, Prefix: prefix(sub), Writer: p.writer, Deleter: p.deleter}, nil)
	if p.pv, err = preserve.New(st, p.writer, p.reader, pkeys, filepath.Join(p.dir, "preservation-staging"), nil); err != nil {
		t.Fatal(err)
	}
	a := authn.New(st)
	_, digest := authn.NewToken(contract.RoleAdmin)
	admin, err := a.BootstrapAdmin(digest, true)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := a.CreatePrincipal(admin, contract.CreatePrincipalRequest{Name: "custodian", Role: contract.RoleCustodian})
	if err != nil {
		t.Fatal(err)
	}
	p.custody = issued.Principal
	if _, err := a.CreateGrant(admin, contract.GrantSpec{Principal: p.custody.PrincipalID, Targets: []string{"qual-web"}, Capabilities: []string{contract.CapRetentionAdminister, contract.CapEvidenceHold},
		Constraints: contract.GrantConstraints{MaxDurationSeconds: 60, MaxEvidenceAgeSeconds: 60, MaxPredicateConditions: 1, OnInsufficientBaseline: "deny", MinEvidenceDurability: contract.DurabilityLocalDurable}}); err != nil {
		t.Fatal(err)
	}
	return p
}

func digestOf(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// commit commits n synthetic records with random bodies of size bytes.
func (p *pipeline) commit(n, size int) []string {
	p.t.Helper()
	var ids []string
	for i := 0; i < n; i++ {
		p.seq++
		body := make([]byte, size)
		rand.Read(body)
		at := p.now()
		rec := &contract.ProducerRecord{
			Format: contract.FormatProducerRecord, Identity: contract.EvidenceIdentity{Installation: installation, Target: "qual-web", Producer: "gw-1", Epoch: p.epoch, Sequence: p.seq},
			Kind: contract.KindHTTPTransaction, CapturePolicy: contract.CapturePolicyRef{Profile: "semantic_full", FailurePolicy: contract.CaptureAvailabilityPreferred, Digest: strings.Repeat("0", 64)},
			ObservedAt: at, CompletedAt: at, SealedAt: at, Completeness: contract.Completeness{Status: contract.CompletenessComplete},
			HTTP: &contract.HTTPTransaction{
				ClientIdentity: contract.ClientIdentity{Method: "direct", TrustRule: "direct-edge-v1", IP: "192.0.2.7"},
				Connection:     contract.Connection{PeerIP: "192.0.2.7"},
				Request: contract.HTTPRequest{Method: "POST", Scheme: "http", RequestURI: fmt.Sprintf("/synthetic/%d", p.seq), Headers: map[string][]string{},
					Body: contract.BodyAccounting{Declared: int64(size), Received: int64(size), Forwarded: int64(size), Retained: int64(size), Complete: true, Termination: contract.TermEOF, SHA256: digestOf(body), Part: contract.PartRequestBody}},
				Response: contract.HTTPResponse{Status: 200, Origin: contract.OriginUpstream, Headers: map[string][]string{}, Body: contract.BodyAccounting{Complete: true, Termination: contract.TermNoBody}},
				Decision: contract.PolicyDecision{Disposition: contract.DispositionForwarded, Canonicalization: contract.CanonicalizationVersion},
			},
			Blobs: []contract.BlobRef{{Part: contract.PartRequestBody, SHA256: digestOf(body), Size: int64(size)}},
		}
		if _, err := p.st.StageBlob(p.binding, p.epoch, p.seq, contract.PartRequestBody, digestOf(body), bytes.NewReader(body)); err != nil {
			p.t.Fatal(err)
		}
		receipt, err := p.st.CommitRecord(p.binding, rec, p.ing.Project)
		if err != nil {
			p.t.Fatal(err)
		}
		ids = append(ids, receipt.EvidenceID)
		p.bodies[receipt.EvidenceID] = body
		p.receipts[receipt.EvidenceID] = receipt
	}
	return ids
}

// drain runs due items of queue through handle until none is due.
func (p *pipeline) drain(queue, leaseName string, handle work.Handler) {
	p.t.Helper()
	l, err := work.Acquire(p.st, leaseName, leaseName+"-qual", 24*time.Hour)
	if err != nil {
		p.t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		var items []work.Item
		p.st.View(func(tx *store.Tx) error { items, _ = work.Due(tx, queue, p.now(), 64); return nil })
		if len(items) == 0 {
			return
		}
		for _, it := range items {
			if err := handle(ctx, l, it); err != nil {
				p.t.Fatalf("%s %s: %v", queue, it.Key, err)
			}
		}
	}
	p.t.Fatalf("%s items stay due", queue)
}

// archive commits every pending record, sealing segments by size and then
// by age.
func (p *pipeline) archive() {
	p.t.Helper()
	l, err := work.Acquire(p.st, archive.LeaseName, "archiver-qual", 24*time.Hour)
	if err != nil {
		p.t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		var s archive.Stats
		p.st.View(func(tx *store.Tx) error { s, err = archive.Overview(tx, p.now(), 1000); return err })
		if err != nil {
			p.t.Fatal(err)
		}
		if s.Pending == 0 && s.Active == 0 {
			return
		}
		if err := p.ar.Step(ctx, l); err != nil {
			p.t.Fatal(err)
		}
		time.Sleep(3 * time.Second) // the segment age bound seals the tail
	}
	p.t.Fatal("records stay pending")
}

func (p *pipeline) read(id string) ([]byte, string, error) {
	b, err := p.st.OpenBody(id, contract.PartRequestBody)
	if err != nil {
		return nil, "", err
	}
	defer b.Close()
	data, err := io.ReadAll(b)
	return data, b.Source, err
}

func percentile(ds []time.Duration, q float64) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	return ds[int(q*float64(len(ds)-1))]
}

// E03-A43: the archive pipeline on Amazon S3 and AWS KMS: records sealed
// into segments (single and multipart uploads), committed with exact
// versions after read-back, evicted locally, then read back through the
// reader role and verified. The report gives local-durable to
// remote-committed timing per record.
func TestArchivePipelineOnS3(t *testing.T) {
	p := newPipeline(t, "pipeline/", archive.Config{SegmentMaxRecords: 200, SegmentMaxAge: 2 * time.Second, MultipartThreshold: 8 << 20, PartSize: 5 << 20, EvictLocalAfter: time.Second})
	ids := p.commit(300, 48<<10)
	start := time.Now()
	p.archive()
	var waits []time.Duration
	segments := map[string]string{}
	p.st.View(func(tx *store.Tx) error {
		for _, id := range ids {
			c, err := archive.GetCustody(tx, id)
			if err != nil || c == nil || c.State != contract.ArchiveCommitted || c.CommittedAt == nil || c.VersionID == "" {
				t.Errorf("custody of %s: %+v %v", id, c, err)
				continue
			}
			waits = append(waits, c.CommittedAt.Sub(p.receipts[id].LocalDurableAt))
			segments[c.SegmentID] = c.VersionID
		}
		return nil
	})
	time.Sleep(1100 * time.Millisecond)
	p.drain(archive.QueueEvict, archive.EvictorLease, p.ar.Evict)
	sources := map[string]int{}
	for _, id := range ids {
		data, source, err := p.read(id)
		if err != nil || !bytes.Equal(data, p.bodies[id]) {
			t.Fatalf("read back %s: %v", id, err)
		}
		sources[source]++
	}
	record("pipeline", map[string]any{"records": len(ids), "record_bytes": 48 << 10, "segments": segments, "archive_seconds": time.Since(start).Seconds(),
		"local_durable_to_remote_committed": map[string]string{"p50": percentile(waits, 0.5).String(), "p95": percentile(waits, 0.95).String(), "max": percentile(waits, 1).String()},
		"read_sources":                      sources})
	if sources[store.SourceArchive] != len(ids) {
		t.Fatalf("reads after eviction did not all come from the archive: %v", sources)
	}
}

// E03-A43: an upload abandoned by a crashed attempt is aborted by the
// archive's reconciliation; nothing remains under the run prefix's
// uploads.
func TestUploadReconciliationOnS3(t *testing.T) {
	p := newPipeline(t, "uploads/", archive.Config{SegmentMaxAge: time.Minute})
	id, err := p.writer.CreateUpload(ctx, "seg/sg_abandonedxxxxxxxxxxxxxxxxxx.dsa")
	if err != nil {
		t.Fatal(err)
	}
	part := make([]byte, 5<<20)
	rand.Read(part)
	if _, err := p.writer.UploadPart(ctx, "seg/sg_abandonedxxxxxxxxxxxxxxxxxx.dsa", id, 1, bytes.NewReader(part), int64(len(part)), objstore.Checksum(part)); err != nil {
		t.Fatal(err)
	}
	n, err := p.ar.CleanupUploads(ctx)
	if err != nil || n != 1 {
		t.Fatalf("reconciliation aborted %d uploads: %v", n, err)
	}
	if ups, err := p.writer.ListUploads(ctx, ""); err != nil || len(ups) != 0 {
		t.Fatalf("uploads remain: %v %v", ups, err)
	}
	record("uploads", map[string]any{"aborted": n})
}

// E03-A44: retention and preservation on Amazon S3: preserved records are
// copied into new segments under the preservation key; routine expiry then
// deletes the routine segment's exact object and manifest versions with
// the deleter role, the preserved copies stay readable through the reader
// role, and the other records read as expired.
func TestRetentionAndPreservationOnS3(t *testing.T) {
	p := newPipeline(t, "retention/", archive.Config{SegmentMaxAge: 2 * time.Second})
	ids := p.commit(6, 4<<10)
	p.archive()
	var seg *archive.Segment
	p.st.View(func(tx *store.Tx) error {
		c, _ := archive.GetCustody(tx, ids[0])
		seg, _ = archive.GetSegment(tx, c.SegmentID)
		return nil
	})
	job, err := p.pv.Create(p.custody, contract.PreservationRequest{Target: "qual-web", EvidenceIDs: ids[:2], Reason: "provider qualification", IdempotencyKey: "qual-preserve-0001"})
	if err != nil {
		t.Fatal(err)
	}
	p.drain(preserve.Queue, preserve.LeaseName, p.pv.Handle)
	if job, err = p.pv.Get(p.custody, job.JobID); err != nil || job.State != "complete" {
		t.Fatalf("preservation job %+v %v", job, err)
	}
	spec := contract.RetentionPolicySpec{Format: contract.FormatRetentionPolicy, Target: "qual-web", Enabled: true, RawSeconds: 3600, DerivedSeconds: 7200, Scope: p.ret.Scope()}
	plan, err := p.ret.Plan(p.custody, contract.RetentionPlanRequest{Policy: spec})
	if err != nil || plan.State != "applicable" {
		t.Fatalf("retention plan %+v %v", plan, err)
	}
	if _, err := p.ret.Apply(p.custody, "qual-web", contract.ApplyRetentionRequest{PlanID: plan.PlanID, Reason: "provider qualification"}); err != nil {
		t.Fatal(err)
	}
	p.advance(90 * time.Minute)
	p.st.Update(func(tx *store.Tx) error {
		return work.Enqueue(tx, retention.Queue, work.LaneBulk, "t:qual-web", p.now(), nil)
	})
	p.drain(retention.Queue, retention.LeaseName, p.ret.Handle)
	in, _ := p.ret.GetIntent(retention.KindSegment, seg.ID)
	if in == nil || in.State != contract.IntentDone {
		t.Fatalf("segment deletion %+v", in)
	}
	vs, err := list(observer)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		if v == prefix(p.sub)+seg.ObjectKey+"@"+seg.VersionID || v == prefix(p.sub)+seg.ManifestKey+"@"+seg.ManifestVer {
			t.Fatalf("an expired segment's version remains: %s", v)
		}
	}
	for i, id := range ids {
		data, source, err := p.read(id)
		switch {
		case i < 2 && (err != nil || !bytes.Equal(data, p.bodies[id]) || source != store.SourcePreserved):
			t.Fatalf("preserved record %s: source %q %v", id, source, err)
		case i >= 2 && !errors.Is(err, store.ErrExpired):
			t.Fatalf("expired record %s: %v", id, err)
		}
	}
	record("retention-preservation", map[string]any{"preserved": 2, "expired": len(ids) - 2, "segment_deleted": seg.ObjectKey, "deleted_versions": []string{seg.VersionID, seg.ManifestVer}})
}

// cleanup deletes every version under the run prefix with the deleter
// role, aborts incomplete uploads under it with the writer role, and
// lists the prefix empty with the observer role.
func cleanup() error {
	wcfg, err := config(writer)
	if err != nil {
		return err
	}
	w := objstore.NewS3(wcfg, auth.Bucket, prefix(""), rehearsal)
	ups, err := w.ListUploads(ctx, "")
	if err != nil {
		return err
	}
	for _, u := range ups {
		if err := w.AbortUpload(ctx, u.Key, u.UploadID); err != nil && !errors.Is(err, objstore.ErrNotFound) {
			return err
		}
	}
	dcfg, err := config(deleter)
	if err != nil {
		return err
	}
	d := objstore.NewS3(dcfg, auth.Bucket, prefix(""), rehearsal)
	deadline := time.Now().Add(5 * time.Minute)
	for {
		vs, err := d.ListVersions(ctx, "")
		if err != nil {
			return err
		}
		if len(vs) == 0 {
			break
		}
		for _, v := range vs {
			if err := d.DeleteVersion(ctx, v.Key, v.VersionID); err != nil && !errors.Is(err, objstore.ErrNotFound) {
				return fmt.Errorf("deleting %s@%s: %w", v.Key, v.VersionID, err)
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%d versions remain under %s", len(vs), prefix(""))
		}
	}
	left, err := list(observer)
	if err != nil {
		return err
	}
	record("cleanup", map[string]any{"prefix": prefix(""), "aborted_uploads": len(ups), "remaining_versions_observer": len(left)})
	if len(left) != 0 {
		return fmt.Errorf("the observer still lists %d versions under %s", len(left), prefix(""))
	}
	return nil
}
