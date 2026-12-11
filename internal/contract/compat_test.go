package contract

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The fixtures under testdata/e01 were produced by the accepted E01 code
// (main 6463e83): a real gateway capture, the platform's projections, a v1
// action request and the resulting action, policy set, executor
// acknowledgment, target configuration and grant. E02 must read every one
// with its E01 meaning (docs/e02-edge-contract.md section 6).

func e01Fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "e01", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// marshalCompact re-encodes v the way the platform canonicalizes records.
func marshalCompact(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func compact(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, data); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// E01 requests and records decode against their frozen v1 schemas, keep
// their meaning, and re-marshal byte for byte, so platform identity digests
// (record conflicts, action idempotency) are unchanged across the upgrade.
func TestE01DocumentsDecodeUnchanged(t *testing.T) {
	for _, tc := range []struct {
		file string
		into any
	}{
		{"producer-record.v1.http.json", &ProducerRecord{}},
		{"action-request.v1.deny.json", &ActionRequest{}},
		{"target-config.v1.json", &TargetConfig{}},
		{"executor-ack.v1.json", &ExecutorAck{}},
	} {
		data := e01Fixture(t, tc.file)
		if err := DecodeBytes(data, tc.into); err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		if got := marshalCompact(t, tc.into); !bytes.Equal(got, compact(t, data)) {
			t.Errorf("%s does not re-marshal byte for byte:\n got %s\nwant %s", tc.file, got, compact(t, data))
		}
	}
	var rec ProducerRecord
	DecodeBytes(e01Fixture(t, "producer-record.v1.http.json"), &rec)
	if rec.V2() || rec.Stage() != StageFinal || !rec.HTTP.ClientIdentity.Resolved() ||
		SourceKey(rec.HTTP.ClientIdentity, rec.HTTP.Connection.ConnectionID) != "peer:"+rec.HTTP.Connection.PeerIP {
		t.Fatalf("E01 record lost its meaning: v2=%v stage=%s identity=%+v", rec.V2(), rec.Stage(), rec.HTTP.ClientIdentity)
	}
	var cfg TargetConfig
	DecodeBytes(e01Fixture(t, "target-config.v1.json"), &cfg)
	if tr := cfg.Trust(); tr.RuleID != DirectTrustRule || tr.Profile != TrustDirect || cfg.Inspection() != nil {
		t.Fatalf("E01 target config maps to %+v, inspection %v", tr, cfg.Inspection())
	}
}

// E01 response documents still validate under the current (additively
// extended) v1 response schemas, and the E01 policy keeps language v1.
func TestE01ResponsesValidateUnderCurrentSchemas(t *testing.T) {
	for _, tc := range []struct {
		file string
		into any
	}{
		{"observation.v1.json", &Observation{}},
		{"request-features.v1.json", &RequestFeatures{}},
		{"raw-evidence.v1.json", &RawEvidence{}},
		{"action.v1.json", &Action{}},
		{"policy-set.v1.json", &PolicySet{}},
		{"grant.v1.json", &Grant{}},
	} {
		data := e01Fixture(t, tc.file)
		if err := json.Unmarshal(data, tc.into); err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		if v := ValidateDocument(tc.into); len(v) > 0 {
			t.Errorf("%s no longer matches its schema: %v", tc.file, v)
		}
	}
	var set PolicySet
	json.Unmarshal(e01Fixture(t, "policy-set.v1.json"), &set)
	for _, p := range set.Policies {
		if p.Match.Language != PolicyLanguageVersion || p.Validate() != nil {
			t.Fatalf("E01 policy %s: language %s, validate %v", p.PolicyID, p.Match.Language, p.Validate())
		}
	}
}

func withField(t *testing.T, data []byte, path []string, value any) []byte {
	t.Helper()
	var doc map[string]any
	json.Unmarshal(data, &doc)
	m := doc
	for _, k := range path[:len(path)-1] {
		next, ok := m[k].(map[string]any)
		if !ok {
			next = map[string]any{}
			m[k] = next
		}
		m = next
	}
	m[path[len(path)-1]] = value
	out, _ := json.Marshal(doc)
	return out
}

// A v1 document cannot carry v2 fields: the frozen v1 schema rejects them,
// so no E01-format document gains new meaning or authority.
func TestV1FormatsRejectV2Fields(t *testing.T) {
	rec := e01Fixture(t, "producer-record.v1.http.json")
	req := e01Fixture(t, "action-request.v1.deny.json")
	cfg := e01Fixture(t, "target-config.v1.json")
	ack := e01Fixture(t, "executor-ack.v1.json")
	for name, tc := range map[string]struct {
		data []byte
		into any
	}{
		"record request_id":       {withField(t, rec, []string{"http", "request_id"}, NewID("rq")), &ProducerRecord{}},
		"record stage":            {withField(t, rec, []string{"http", "stage"}, "open"), &ProducerRecord{}},
		"record proxy identity":   {withField(t, rec, []string{"http", "client_identity", "method"}, "trusted_l7_header"), &ProducerRecord{}},
		"record listener":         {withField(t, rec, []string{"http", "connection", "listener"}, map[string]any{"id": "edge", "kind": "direct"}), &ProducerRecord{}},
		"record segment kind":     {withField(t, rec, []string{"kind"}, "stream_segment"), &ProducerRecord{}},
		"request source clause":   {withField(t, req, []string{"deny", "source"}, map[string]any{"cidrs": []any{"192.0.2.7/32"}}), &ActionRequest{}},
		"request body clause":     {withField(t, req, []string{"deny", "body"}, map[string]any{"representation": "payload_bytes.v1", "literals": []any{map[string]any{"text": "evil"}}, "max_inspect_bytes": 1024}), &ActionRequest{}},
		"config client identity":  {withField(t, cfg, []string{"client_identity"}, map[string]any{"rule_id": "edge", "revision": 1, "profile": "direct"}), &TargetConfig{}},
		"config body inspection":  {withField(t, cfg, []string{"body_inspection"}, map[string]any{"max_inspect_bytes": 1024, "allow_indeterminate_pass": false, "allow_body_probes": false, "max_body_previews_per_hour": 1}), &TargetConfig{}},
		"ack instance":            {withField(t, ack, []string{"instance"}, map[string]any{"lineage": strings.Repeat("a", 26), "counter": 1}), &ExecutorAck{}},
		"unknown producer format": {withField(t, rec, []string{"format"}, "drost.sentry.producer-record.v3"), &ProducerRecord{}},
	} {
		err := DecodeBytes(tc.data, tc.into)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if code := err.(*APIError).Code; code != ErrSchemaViolation && code != ErrInvalidRequest {
			t.Errorf("%s: %s", name, code)
		}
	}
}

// The same v2 additions are accepted under the v2 format when coherent.
func TestV2FormatsAcceptTheirFields(t *testing.T) {
	req := withField(t, e01Fixture(t, "action-request.v1.deny.json"), []string{"format"}, FormatActionRequestV2)
	req = withField(t, req, []string{"deny", "source"}, map[string]any{"cidrs": []any{"192.0.2.7/32"}})
	req = withField(t, req, []string{"deny", "body"}, map[string]any{"representation": "payload_bytes.v1", "literals": []any{map[string]any{"text": "; cat /etc/passwd"}}, "pattern": "(?i)union\\s+select", "max_inspect_bytes": 4096})
	var ar ActionRequest
	if err := DecodeBytes(req, &ar); err != nil {
		t.Fatal(err)
	}
	if !ar.Deny.UsesV2() || ar.Deny.Conditions() != 6 {
		t.Fatalf("v2 request %+v conditions %d", ar.Deny, ar.Deny.Conditions())
	}
	ack := withField(t, e01Fixture(t, "executor-ack.v1.json"), []string{"format"}, FormatExecutorAckV2)
	if err := DecodeBytes(ack, &ExecutorAck{}); err == nil {
		t.Fatal("executor-ack v2 without instance and trust rule accepted")
	}
	ack = withField(t, ack, []string{"instance"}, map[string]any{"lineage": strings.Repeat("b", 26), "counter": 3})
	ack = withField(t, ack, []string{"trust_rule"}, "direct-edge-v1")
	ack = withField(t, ack, []string{"trust_revision"}, 1)
	if err := DecodeBytes(ack, &ExecutorAck{}); err != nil {
		t.Fatal(err)
	}
}

func TestSourceAndBodyClauseBounds(t *testing.T) {
	for _, bad := range []string{"10.0.0.0/8", "192.0.2.9/24", "2001:db8::1", "::ffff:192.0.2.1", "not-an-ip", "192.0.2.300"} {
		if err := (&SourceClause{CIDRs: []string{bad}}).Validate(); err == nil {
			t.Errorf("source %q accepted", bad)
		}
	}
	if err := (&SourceClause{CIDRs: []string{"192.0.2.9/32", "198.51.100.0/24"}}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (&SourceClause{CIDRs: []string{"192.0.2.9/32", "192.0.2.9/32"}}).Validate(); err == nil {
		t.Error("duplicate prefix accepted")
	}
	ok := BodyClause{Representation: RepresentationPayloadBytes, Literals: []BodyLiteral{{Text: "abcd"}}, MaxInspectBytes: 1024}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	small := ok
	small.Pattern = `[a-z]{1,100}[0-9]{1,100}zz`
	if err := small.Validate(); err != nil {
		t.Fatalf("pattern within the cost bound at 1 KiB: %v", err)
	}
	for name, mutate := range map[string]func(b *BodyClause){
		"short literal":     func(b *BodyClause) { b.Literals[0].Text = "abc" },
		"long literal":      func(b *BodyClause) { b.Literals[0].Text = strings.Repeat("a", 257) },
		"two forms":         func(b *BodyClause) { b.Literals[0].Base64 = "YWJjZA==" },
		"non-printable":     func(b *BodyClause) { b.Literals[0].Text = "ab\x01cd" },
		"bad base64":        func(b *BodyClause) { b.Literals[0] = BodyLiteral{Base64: "%%%"} },
		"no matcher":        func(b *BodyClause) { b.Literals = nil },
		"too many literals": func(b *BodyClause) { b.Literals = make([]BodyLiteral, 9) },
		"representation":    func(b *BodyClause) { b.Representation = "json.v1" },
		"inspect zero":      func(b *BodyClause) { b.MaxInspectBytes = 0 },
		"inspect ceiling":   func(b *BodyClause) { b.MaxInspectBytes = CeilingMaxInspectBytes + 1 },
		"indeterminate":     func(b *BodyClause) { b.OnIndeterminate = "allow" },
		"backreference":     func(b *BodyClause) { b.Pattern = `(a)\1` },
		"lookahead":         func(b *BodyClause) { b.Pattern = `a(?=b)` },
		"repeat count":      func(b *BodyClause) { b.Pattern = `a{101}` },
		"nested blowup":     func(b *BodyClause) { b.Pattern = `((a{100}){100}){100}` },
		"pattern length":    func(b *BodyClause) { b.Pattern = strings.Repeat("a", 257) },
		"program size":      func(b *BodyClause) { b.Pattern = `(?:[a-z]{100}){30}` },
		"matching cost": func(b *BodyClause) {
			b.Pattern, b.MaxInspectBytes = `[a-z]{1,100}[0-9]{1,100}zz`, CeilingMaxInspectBytes
		},
	} {
		b := ok
		b.Literals = append([]BodyLiteral(nil), ok.Literals...)
		mutate(&b)
		if err := b.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestCompiledLanguageGating(t *testing.T) {
	body := &CompiledBody{Representation: RepresentationPayloadBytes, Matcher: BodyMatcherVersion, Mode: InspectModePreForward, Literals: []CompiledLiteral{{Base64: "YWJjZA=="}}, MaxInspectBytes: 1024, OnIndeterminate: BodyIndeterminateDeny}
	if err := (&CompiledMatch{Language: PolicyLanguageVersion, Methods: []string{"POST"}, Body: body, OnIndeterminate: "match"}).Validate(); err == nil {
		t.Error("v1 language with a body clause accepted")
	}
	if err := (&CompiledMatch{Language: PolicyLanguageV2, Methods: []string{"POST"}, OnIndeterminate: "match"}).Validate(); err == nil {
		t.Error("v2 language without a v2 clause accepted")
	}
	if err := (&CompiledMatch{Language: PolicyLanguageV2, Body: body, OnIndeterminate: "match"}).Validate(); err != nil {
		t.Fatal(err)
	}
	// A clause with conditions on fields is compiled for the second matcher, which this build
	// implements. A build that does not refuses it here, and does not enforce what is left of it.
	fields := *body
	fields.Matcher, fields.Literals = BodyMatcherVersionV2, nil
	fields.Multipart = []MultipartCondition{{Name: "note", Op: "present"}}
	if err := (&CompiledMatch{Language: PolicyLanguageV2, Body: &fields, OnIndeterminate: "match"}).Validate(); err != nil {
		t.Fatal(err)
	}
	unknown := *body
	unknown.Matcher = "drost.sentry.body-matcher.v3"
	if err := (&CompiledMatch{Language: PolicyLanguageV2, Body: &unknown, OnIndeterminate: "match"}).Validate(); err == nil {
		t.Error("unknown body matcher version accepted")
	}
	src := &CompiledSource{Prefixes: []string{"192.0.2.0/24"}, TrustRule: "edge-l7", TrustRevision: 2}
	if err := (&CompiledMatch{Language: PolicyLanguageV2, Source: src, OnIndeterminate: "match"}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (&CompiledMatch{Language: "drost.sentry.request-predicate.v3", Source: src, OnIndeterminate: "match"}).Validate(); err == nil {
		t.Error("unknown language accepted")
	}
}

func TestPartManifestContiguity(t *testing.T) {
	sha := strings.Repeat("a", 64)
	good := PartManifest{Part: PartResponseBody, SHA256: sha, Segments: []SegmentRef{{Sequence: 3, Index: 0, Offset: 0, Length: 10, SHA256: sha}, {Sequence: 5, Index: 1, Offset: 15, Length: 5, SHA256: sha}}, Gaps: []ByteRange{{Offset: 10, Length: 5}}}
	if err := good.validate(); err != nil || good.Retained() != 15 {
		t.Fatalf("%v retained %d", err, good.Retained())
	}
	for name, m := range map[string]PartManifest{
		"overlap":   {Part: PartResponseBody, SHA256: sha, Segments: []SegmentRef{{Sequence: 3, Index: 0, Offset: 0, Length: 10, SHA256: sha}, {Sequence: 4, Index: 1, Offset: 5, Length: 5, SHA256: sha}}},
		"hole":      {Part: PartResponseBody, SHA256: sha, Segments: []SegmentRef{{Sequence: 3, Index: 0, Offset: 0, Length: 10, SHA256: sha}, {Sequence: 4, Index: 1, Offset: 12, Length: 5, SHA256: sha}}},
		"order":     {Part: PartResponseBody, SHA256: sha, Segments: []SegmentRef{{Sequence: 3, Index: 1, Offset: 0, Length: 10, SHA256: sha}}},
		"stray gap": {Part: PartResponseBody, SHA256: sha, Segments: []SegmentRef{{Sequence: 3, Index: 0, Offset: 0, Length: 10, SHA256: sha}}, Gaps: []ByteRange{{Offset: 20, Length: 1}}},
	} {
		if err := m.validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSourceKeys(t *testing.T) {
	conn := strings.Repeat("c", 26)
	for _, tc := range []struct {
		id   ClientIdentity
		want string
	}{
		{ClientIdentity{Method: MethodDirect, TrustRule: DirectTrustRule, IP: "192.0.2.1"}, "peer:192.0.2.1"},
		{ClientIdentity{Method: MethodTrustedL7Header, TrustRule: "edge-l7", IP: "198.51.100.4", Resolution: ResolutionResolved, Assertion: "xff_rightmost"}, "client:198.51.100.4"},
		{ClientIdentity{Method: MethodNone, TrustRule: "edge-l7", Resolution: ResolutionUnresolved, Reason: UnresolvedAssertionMissing}, "unresolved:" + conn},
	} {
		if got := SourceKey(tc.id, conn); got != tc.want {
			t.Errorf("%+v: %s want %s", tc.id, got, tc.want)
		}
	}
}
