package awskms

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/archive/segment"
	"github.com/drost-ai/sentry/internal/awsconf"
	"github.com/drost-ai/sentry/internal/fixture"
	"github.com/drost-ai/sentry/internal/keys"
)

const keyARN = "arn:aws:kms:us-test-1:000000000000:key/11111111-2222-3333-4444-555555555555"

// fixtureEnv runs the test-only S3/KMS protocol fixture in process and
// writes owner-only credential files for three roles.
type fixtureEnv struct {
	url     string
	control fixture.Control
	files   map[string]string
}

func startFixture(t *testing.T) fixtureEnv {
	t.Helper()
	dir := t.TempDir()
	adminTok := filepath.Join(dir, "admin.token")
	os.WriteFile(adminTok, []byte("fixture-admin-token-0123456789"), 0o600)
	creds := []fixture.ObjectStoreCredential{
		{AccessKey: "AKIAWRITER0000000001", SecretKey: "writer-secret-0000000000000000000000001", Allow: []string{"kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"}, KMSKeys: []string{keyARN}, RequireContext: map[string]string{"installation": "inst"}},
		{AccessKey: "AKIAREADER0000000001", SecretKey: "reader-secret-0000000000000000000000001", Allow: []string{"kms:Decrypt"}, KMSKeys: []string{keyARN}, RequireContext: map[string]string{"installation": "inst"}},
		{AccessKey: "AKIAOTHER00000000001", SecretKey: "other-secret-00000000000000000000000001", Allow: []string{"s3:GetObject"}},
	}
	store, err := fixture.NewObjectStore(fixture.ObjectStoreConfig{Format: fixture.ObjectStoreFormat, Region: "us-test-1", Credentials: creds,
		KMSKeys: []fixture.ObjectStoreKMSKey{{ARN: keyARN, Enabled: true}}, AdminTokenFile: adminTok})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(store)
	t.Cleanup(srv.Close)
	e := fixtureEnv{url: srv.URL, control: fixture.Control{URL: srv.URL, Token: "fixture-admin-token-0123456789"}, files: map[string]string{}}
	for name, c := range map[string]fixture.ObjectStoreCredential{"writer": creds[0], "reader": creds[1], "other": creds[2]} {
		path := filepath.Join(dir, name+".json")
		data, _ := json.Marshal(map[string]string{"access_key_id": c.AccessKey, "secret_access_key": c.SecretKey})
		os.WriteFile(path, data, 0o600)
		e.files[name] = path
	}
	return e
}

func (e fixtureEnv) provider(t *testing.T, role string) *Provider {
	t.Helper()
	s := awsconf.Settings{Region: "us-test-1", Endpoint: e.url, CredentialsFrom: awsconf.SourceStaticFile, CredentialsFile: e.files[role]}
	cfg, err := awsconf.Load(context.Background(), s, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(cfg, keyARN, e.url)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var ctx = context.Background()

func binding() keys.Binding {
	return keys.Binding{Installation: "inst", Target: "demo-web", Class: "routine", Unit: "sg_kkkkkkkkkkkkkkkkkkkkkkkkkk", Format: segment.Format}
}

// E03-A16 (SC-06, client behavior against the test-only fixture; AWS KMS
// itself is SC-17): envelope keys through the real AWS SDK path with SigV4,
// role separation, encryption-context conditions, key denial and recovery,
// injected outages, and no fallback.
func TestKMSEnvelopeAgainstProtocolFixture(t *testing.T) {
	e := startFixture(t)
	writer, reader, other := e.provider(t, "writer"), e.provider(t, "reader"), e.provider(t, "other")
	if err := writer.Preflight(ctx); err != nil {
		t.Fatal(err)
	}
	dek, w, err := writer.GenerateDataKey(ctx, binding())
	if err != nil || len(dek) != 32 || w.Provider != keys.ProviderAWSKMS || w.KeyRef != keyARN {
		t.Fatalf("generate: %v %+v", err, w)
	}
	for name, p := range map[string]*Provider{"writer": writer, "reader": reader} {
		got, err := p.Unwrap(ctx, w, binding())
		if err != nil || !bytes.Equal(got, dek) {
			t.Fatalf("%s unwrap: %v", name, err)
		}
	}
	// Another binding (target) does not decrypt: the encryption context is
	// part of the ciphertext's authentication.
	b := binding()
	b.Target = "other-web"
	if _, err := writer.Unwrap(ctx, w, b); !errors.Is(err, keys.ErrMismatch) {
		t.Fatalf("other binding: %v", err)
	}
	// The reader role cannot create keys; an unrelated role cannot use the
	// key at all; a binding for another installation is refused by the
	// credential's context condition.
	if _, _, err := reader.GenerateDataKey(ctx, binding()); !keys.IsUnavailable(err) {
		t.Fatalf("reader generated a key: %v", err)
	}
	if _, err := other.Unwrap(ctx, w, binding()); !keys.IsUnavailable(err) {
		t.Fatalf("unrelated role decrypted: %v", err)
	}
	foreign := binding()
	foreign.Installation = "someone-else"
	if _, _, err := writer.GenerateDataKey(ctx, foreign); !keys.IsUnavailable(err) {
		t.Fatalf("another installation's context: %v", err)
	}
	// Key disabled: explicit unavailability, then recovery.
	e.control.SetKMSKey(keyARN, false)
	if _, err := writer.Unwrap(ctx, w, binding()); !keys.IsUnavailable(err) {
		t.Fatalf("disabled key: %v", err)
	}
	if err := writer.Preflight(ctx); !keys.IsUnavailable(err) {
		t.Fatalf("preflight of a disabled key: %v", err)
	}
	e.control.SetKMSKey(keyARN, true)
	if got, err := writer.Unwrap(ctx, w, binding()); err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("after re-enabling: %v", err)
	}
	// Outage (service error, throttling): unavailable, never a fallback.
	e.control.Fault("kms:Decrypt", "fail", 5, 500, "KMSInternalException") // more than the SDK's retries
	if _, err := writer.Unwrap(keysContext(t), w, binding()); !keys.IsUnavailable(err) {
		t.Fatalf("injected KMS failure: %v", err)
	}
	// A cached provider keeps serving the exact key it unwrapped (bounded
	// TTL), and the cache never crosses bindings.
	cache := keys.NewCache(writer, 4, time.Minute)
	if _, err := cache.Unwrap(ctx, w, binding()); err != nil {
		t.Fatal(err)
	}
	e.control.SetKMSKey(keyARN, false)
	if got, err := cache.Unwrap(ctx, w, binding()); err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("cached key during a KMS denial: %v", err)
	}
	cache.Purge()
	if _, err := cache.Unwrap(ctx, w, binding()); !keys.IsUnavailable(err) {
		t.Fatalf("purged cache during a KMS denial: %v", err)
	}
	e.control.SetKMSKey(keyARN, true)
	ops, _ := e.control.Log()
	if len(ops) == 0 {
		t.Fatal("fixture recorded no operations")
	}
}

// keysContext gives each KMS call a bounded deadline (the SDK retries
// server errors; the test checks the classified result, not retry counts).
func keysContext(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return c
}

// An archive segment sealed with a KMS-wrapped payload key opens with the
// reader role and only under its own binding.
func TestSegmentWithKMSKey(t *testing.T) {
	e := startFixture(t)
	writer, reader := e.provider(t, "writer"), e.provider(t, "reader")
	h := segment.Header{SegmentID: binding().Unit, Installation: "inst", Target: "demo-web", Class: "routine", CreatedAt: time.Now().UTC()}
	dek, w, err := writer.GenerateDataKey(ctx, h.Binding())
	if err != nil {
		t.Fatal(err)
	}
	h.Key = w
	var buf bytes.Buffer
	sw, _ := segment.NewWriter(&buf, h, dek)
	sw.Add("ev1_00000000000000000000000000000001", "envelope", bytes.NewReader([]byte("record")))
	sum, err := sw.Close()
	if err != nil {
		t.Fatal(err)
	}
	s, err := segment.Open(ctx, bytes.NewReader(buf.Bytes()), sum.Size, segment.Expect{SegmentID: h.SegmentID, Installation: "inst", Target: "demo-web", Class: "routine"}, reader.Unwrap)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := s.OpenEntry(s.Entries()[0])
	var out bytes.Buffer
	if _, err := out.ReadFrom(r); err != nil || out.String() != "record" {
		t.Fatalf("entry: %v %q", err, out.String())
	}
}
