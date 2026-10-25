package api_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/testenv"
)

func post(t *testing.T, env *testenv.Env, path, contentType string, body []byte, headers ...string) {
	t.Helper()
	req, _ := http.NewRequest("POST", env.GatewayURL()+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

// EC-08: every agent with a grant on the target gets the same safe body
// features: traits, opaque fragment handles for the substrings that tripped
// them, and form fields with name/value handles. None of the body bytes is
// disclosed, and raw reads keep their own grant.
func TestBodyFeatures(t *testing.T) {
	env, reader, defender := setup(t, testenv.Options{})
	form := "user=alice-sentinel&cmd=ls%3Bcat+%2Fetc%2Fpasswd&user=bob-sentinel&note=..%2F..%2Fsecret-notes&bad=%zz&=x"
	post(t, env, "/upload", "application/x-www-form-urlencoded", []byte(form))
	text := `{"q":"1' OR 1=1 --","p":"<script>alert(1)</script>"}`
	post(t, env, "/upload", "application/json", []byte(text))
	post(t, env, "/upload", "application/json", []byte(text))
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(text))
	zw.Close()
	post(t, env, "/upload", "application/json", gz.Bytes(), "Content-Encoding", "gzip")
	long := strings.Repeat("field=valuevalue&", 5000) // 85,000 bytes: past the 64 KiB projection bound
	post(t, env, "/upload", "application/x-www-form-urlencoded", []byte(long))
	ids := env.WaitObservations(5, 10*time.Second)

	r := defender.do("POST", "/v1/request-features/query", contract.FeatureQuery{Target: "demo-web", EvidenceIDs: ids})
	var page contract.FeaturePage
	r.into(t, &page)
	for _, secret := range []string{"alice-sentinel", "bob-sentinel", "passwd", "secret-notes", "script", "alert", "1=1"} {
		if bytes.Contains(r.Body, []byte(secret)) {
			t.Fatalf("feature response discloses %q", secret)
		}
	}
	byID := map[string]contract.RequestFeatures{}
	for _, f := range page.Features {
		byID[f.EvidenceID] = f
	}
	if len(byID) != 5 {
		t.Fatalf("%d features", len(byID))
	}

	f := byID[ids[0]].Body
	if f.Representation != contract.RepresentationPayloadBytes || f.Encoding != "" || f.FormTruncated || len(f.FormFields) != 6 {
		t.Fatalf("form body %+v", f)
	}
	names := []string{}
	for _, ff := range f.FormFields {
		names = append(names, ff.Name)
	}
	if strings.Join(names, ",") != "user,cmd,user,note,bad," {
		t.Fatalf("form names %v", names)
	}
	users := []contract.FieldFeature{f.FormFields[0], f.FormFields[2]}
	if users[0].Repeated != 1 || users[1].Repeated != 2 || users[0].ValueHandle == users[1].ValueHandle {
		t.Fatalf("duplicate field %+v", users)
	}
	if cmd := f.FormFields[1]; !cmd.Shape.ShellMeta {
		t.Fatalf("decoded form value traits %+v", cmd.Shape)
	}
	// Invalid percent-encoding: the shape describes the raw value.
	if bad := f.FormFields[4]; bad.Shape.PercentEncoded || bad.Shape.Length != 3 || bad.Shape.Class != "printable" {
		t.Fatalf("invalid percent-encoding shape %+v", bad.Shape)
	}
	if empty := f.FormFields[5]; empty.Name != "" || empty.NameHandle == "" {
		t.Fatalf("empty field name %+v", empty)
	}
	traversal := fragment(f, "path_traversal")
	if traversal == nil || traversal.Length != len("..%2F..%2Fsecret-notes") || traversal.Offset != int64(strings.Index(form, "..%2F")) {
		t.Fatalf("traversal fragment %+v in %+v", traversal, f.Fragments)
	}

	j1, j2 := byID[ids[1]].Body, byID[ids[2]].Body
	sql, markup := fragment(j1, "sql_metacharacters"), fragment(j1, "markup_metacharacters")
	if !j1.SQLMeta || sql == nil || markup == nil || len(j1.FormFields) != 0 {
		t.Fatalf("text body %+v", j1)
	}
	if sql.Length != len("' OR 1=1") || markup.Length != len(`<script>alert(1)</script>"}`) {
		t.Fatalf("fragment extents %+v %+v", sql, markup)
	}
	// Same bytes on the same target: the same handle, so agents can
	// correlate without seeing the bytes.
	if again := fragment(j2, "sql_metacharacters"); again == nil || again.Handle != sql.Handle {
		t.Fatalf("fragment handle not stable: %+v vs %+v", again, sql)
	}

	enc := byID[ids[3]].Body
	if enc.Encoding != "gzip" || len(enc.Fragments) != 0 || enc.SQLMeta || enc.ShellMeta || enc.Traversal {
		t.Fatalf("encoded body described as payload traits: %+v", enc)
	}

	big := byID[ids[4]].Body
	if !big.FormTruncated || big.Inspected != 64<<10 || big.Received != int64(len(long)) || len(big.FormFields) != 64 {
		t.Fatalf("bounded form projection: truncated=%v inspected=%d received=%d fields=%d", big.FormTruncated, big.Inspected, big.Received, len(big.FormFields))
	}

	// The same projection for every agent; raw bytes need evidence.raw_read.
	var readerPage contract.FeaturePage
	reader.do("POST", "/v1/request-features/query", contract.FeatureQuery{Target: "demo-web", EvidenceIDs: ids[:1]}).into(t, &readerPage)
	if len(readerPage.Features) != 1 || readerPage.Features[0].Body.FormFields[0].ValueHandle != users[0].ValueHandle {
		t.Fatal("agents see different projections")
	}
	if r := defender.do("POST", "/v1/evidence/"+ids[0]+"/access", contract.RawAccessRequest{Reason: "body bytes"}); r.Status != 403 || r.code() != contract.ErrRawReadNotGranted {
		t.Fatalf("raw read without the grant: %d %s", r.Status, r.Body)
	}
}

func fragment(b contract.BodyFeature, trait string) *contract.BodyFragment {
	for i := range b.Fragments {
		if b.Fragments[i].Trait == trait {
			return &b.Fragments[i]
		}
	}
	return nil
}
