package fixture

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// signV4 is an independent SigV4 signer for fixture tests (not the AWS
// SDK), so the verifier is checked against the documented algorithm.
func signV4(r *http.Request, body []byte, access, secret, region, service string, at time.Time) {
	sum := sha256.Sum256(body)
	payload := hex.EncodeToString(sum[:])
	amz := at.UTC().Format("20060102T150405Z")
	date := amz[:8]
	r.Header.Set("X-Amz-Date", amz)
	r.Header.Set("X-Amz-Content-Sha256", payload)
	signed := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	canonHeaders := "host:" + r.Host + "\nx-amz-content-sha256:" + payload + "\nx-amz-date:" + amz + "\n"
	path := r.URL.EscapedPath()
	canonical := strings.Join([]string{r.Method, path, canonicalQuery(r.URL.Query()), canonHeaders, strings.Join(signed, ";"), payload}, "\n")
	cs := sha256.Sum256([]byte(canonical))
	scope := date + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amz + "\n" + scope + "\n" + hex.EncodeToString(cs[:])
	mac := func(k []byte, d string) []byte { m := hmac.New(sha256.New, k); m.Write([]byte(d)); return m.Sum(nil) }
	k := mac(mac(mac(mac([]byte("AWS4"+secret), date), region), service), "aws4_request")
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+access+"/"+scope+", SignedHeaders="+strings.Join(signed, ";")+", Signature="+hex.EncodeToString(mac(k, toSign)))
}

// The fixture authenticates every request: a correct signature passes; a
// wrong secret, region, time or payload, an unknown key, an unsigned
// request and an action or prefix the credential lacks are refused.
func TestObjectStoreAuthenticatesRequests(t *testing.T) {
	store, err := NewObjectStore(ObjectStoreConfig{Format: ObjectStoreFormat, Region: "us-test-1",
		Buckets:     []ObjectStoreBucket{{Name: "b", Versioning: "Enabled"}},
		Credentials: []ObjectStoreCredential{{AccessKey: "AKIA1", SecretKey: "s1", Allow: []string{"s3:PutObject", "s3:GetObject"}, Prefix: "p/"}}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(store)
	defer srv.Close()
	do := func(method, path string, body []byte, sign func(*http.Request)) int {
		r, _ := http.NewRequest(method, srv.URL+path, bytes.NewReader(body))
		if sign != nil {
			sign(r)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	now := time.Now()
	ok := func(access, secret, region string, at time.Time) func(*http.Request) {
		return func(r *http.Request) { signV4(r, []byte("data"), access, secret, region, "s3", at) }
	}
	if c := do("PUT", "/b/p/obj", []byte("data"), ok("AKIA1", "s1", "us-test-1", now)); c != 200 {
		t.Fatalf("signed put: %d", c)
	}
	cases := map[string]int{
		"unsigned":       do("PUT", "/b/p/obj", []byte("data"), nil),
		"wrong secret":   do("PUT", "/b/p/obj", []byte("data"), ok("AKIA1", "s2", "us-test-1", now)),
		"wrong region":   do("PUT", "/b/p/obj", []byte("data"), ok("AKIA1", "s1", "us-other-1", now)),
		"stale time":     do("PUT", "/b/p/obj", []byte("data"), ok("AKIA1", "s1", "us-test-1", now.Add(-time.Hour))),
		"unknown key":    do("PUT", "/b/p/obj", []byte("data"), ok("AKIA9", "s1", "us-test-1", now)),
		"payload swap":   do("PUT", "/b/p/obj", []byte("DATA"), ok("AKIA1", "s1", "us-test-1", now)),
		"outside prefix": do("PUT", "/b/q/obj", []byte("data"), ok("AKIA1", "s1", "us-test-1", now)),
		"not allowed": do("DELETE", "/b/p/obj", nil, func(r *http.Request) {
			signV4(r, nil, "AKIA1", "s1", "us-test-1", "s3", now)
		}),
	}
	for name, code := range cases {
		if code != 403 && code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
}

func TestResourcePatterns(t *testing.T) {
	for _, c := range []struct {
		pattern, key string
		want         bool
	}{
		{"q/*/seg/*", "q/run-1/case/seg/a.dsa", true},
		{"q/*/seg/*", "q/run-1/case/not-seg/a", false},
		{"q/*/seg/*", "q/seg/a", false},
		{"q/*", "q/", true},
		{"q/exact", "q/exact", true},
		{"q/exact", "q/exact2", false},
	} {
		if got := resourceMatch(c.pattern, c.key); got != c.want {
			t.Errorf("%s ~ %s = %v", c.pattern, c.key, got)
		}
	}
}

func TestAWSMissingObjectDisclosureAndMultipartListingScope(t *testing.T) {
	o, err := NewObjectStore(ObjectStoreConfig{Format: ObjectStoreFormat, Region: "us-test-1",
		Buckets: []ObjectStoreBucket{{Name: "b", Versioning: "Enabled"}},
		Credentials: []ObjectStoreCredential{
			{AccessKey: "reader", SecretKey: "secret", Prefix: "p/", Allow: []string{"s3:GetObject", "s3:ListBucketVersions", "s3:ListBucketMultipartUploads"}},
			{AccessKey: "lister", SecretKey: "secret", Prefix: "p/", Allow: []string{"s3:GetObject", "s3:ListBucket"}},
			{AccessKey: "other", SecretKey: "secret", Prefix: "q/", Allow: []string{"s3:PutObject"}},
		}})
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, access string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://fixture"+path, nil)
		signV4(r, nil, access, "secret", "us-test-1", "s3", time.Now())
		w := httptest.NewRecorder()
		o.ServeHTTP(w, r)
		return w
	}
	if r := do("HEAD", "/b/p/missing", "reader"); r.Code != 403 {
		t.Fatalf("missing HEAD without ListBucket: %d", r.Code)
	}
	if r := do("HEAD", "/b/p/missing", "lister"); r.Code != 404 {
		t.Fatalf("missing HEAD with ListBucket: %d", r.Code)
	}
	if r := do("GET", "/b?versions&prefix=p/", "reader"); r.Code != 200 {
		t.Fatalf("authorized absence witness: %d", r.Code)
	}
	if r := do("POST", "/b/q/segment?uploads", "other"); r.Code != 200 {
		t.Fatalf("other prefix synthetic upload: %d", r.Code)
	}
	if r := do("GET", "/b?uploads&prefix=q/", "reader"); r.Code != 200 || !strings.Contains(r.Body.String(), "q/segment") {
		t.Fatalf("multipart listing must expose its bucket-level scope: %d %s", r.Code, r.Body.String())
	}
	for _, path := range []string{"/b?versions&prefix=q/", "/b/q/segment"} {
		if r := do("GET", path, "reader"); r.Code != 403 {
			t.Fatalf("outside-prefix object/version access %s: %d", path, r.Code)
		}
	}
}
