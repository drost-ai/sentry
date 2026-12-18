package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// match runs the command over one predicate and its samples and returns the
// report and the exit code.
func match(t *testing.T, predicate string, samples []map[string]any, extra ...string) (matchReport, int) {
	t.Helper()
	dir := t.TempDir()
	predPath := filepath.Join(dir, "predicate.json")
	if err := os.WriteFile(predPath, []byte(predicate), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-predicate", predPath}
	if samples != nil {
		var lines []string
		for _, sample := range samples {
			raw, err := json.Marshal(sample)
			if err != nil {
				t.Fatal(err)
			}
			lines = append(lines, string(raw))
		}
		reqPath := filepath.Join(dir, "requests.jsonl")
		if err := os.WriteFile(reqPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-requests", reqPath)
	}
	var stdout, stderr bytes.Buffer
	code := run(append(args, extra...), &stdout, &stderr)
	var rep matchReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("the report is not JSON: %v\n%s", err, stdout.String())
	}
	return rep, code
}

// A multipart upload that carries a binary file beside a text field: the
// bytes a gateway sees, which no JSON string can hold.
func binaryMultipart(title string) []byte {
	var body bytes.Buffer
	body.WriteString("--XBOUND\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n")
	body.WriteString(title)
	body.WriteString("\r\n--XBOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n")
	body.Write([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0xd8, 0xfe, 0x00, 0x80})
	body.WriteString("\r\n--XBOUND--\r\n")
	return body.Bytes()
}

const uploadRoute = `"methods":["POST"],"route":{"path":{"op":"exact","value":"/api/upload"}}`

func upload(body []byte) map[string]any {
	return map[string]any{
		"label": "upload", "method": "POST", "path": "/api/upload",
		"content_type": "multipart/form-data; boundary=XBOUND",
		"body_base64":  base64.StdEncoding.EncodeToString(body),
	}
}

func TestBinaryBodyIsMatchedAsBytes(t *testing.T) {
	body := binaryMultipart("MARKER_42 here")

	// A pattern needs valid UTF-8. Over a binary upload it cannot decide, and
	// with on_indeterminate pass the predicate does not apply.
	pass := `{` + uploadRoute + `,"body":{"representation":"payload_bytes.v1","max_inspect_bytes":16384,"pattern":"MARKER_[0-9]+","on_indeterminate":"pass"}}`
	rep, code := match(t, pass, []map[string]any{upload(body)})
	if code != 0 || !rep.Valid || len(rep.Results) != 1 {
		t.Fatalf("code %d, report %+v", code, rep)
	}
	got := rep.Results[0]
	if got.Matched || got.Outcome != "no_match" || !got.BodyPassed || got.BodyOutcome != "indeterminate" {
		t.Fatalf("a pattern over a binary body with on_indeterminate pass must not match: %+v", got)
	}
	if len(got.Reasons) != 1 || got.Reasons[0] != "body:invalid_utf8" {
		t.Fatalf("the reason must say the body is not valid UTF-8: %v", got.Reasons)
	}
	if got.BodyBytes != len(body) {
		t.Fatalf("body_bytes is %d, the sample carried %d", got.BodyBytes, len(body))
	}

	// The same pattern, failing closed: indeterminate, which a deny matches.
	deny := strings.Replace(pass, `"on_indeterminate":"pass"`, `"on_indeterminate":"deny"`, 1)
	rep, _ = match(t, deny, []map[string]any{upload(body)})
	got = rep.Results[0]
	if !got.Matched || got.Outcome != "indeterminate" || rep.IndeterminateCount != 1 {
		t.Fatalf("with on_indeterminate deny an undecidable body is denied: %+v", got)
	}

	// A literal is compared with the raw bytes, so it decides a binary body.
	literal := `{` + uploadRoute + `,"body":{"representation":"payload_bytes.v1","max_inspect_bytes":16384,"literals":[{"text":"MARKER_42"}],"on_indeterminate":"pass"}}`
	rep, _ = match(t, literal, []map[string]any{upload(body)})
	got = rep.Results[0]
	if !got.Matched || got.Outcome != "match" || len(got.Reasons) != 0 {
		t.Fatalf("a literal must match the raw bytes of a binary body: %+v", got)
	}
}

func TestBodyBase64WinsOverBodyText(t *testing.T) {
	predicate := `{` + uploadRoute + `,"body":{"representation":"payload_bytes.v1","max_inspect_bytes":16384,"literals":[{"text":"exact-bytes"}]}}`
	sample := upload([]byte("exact-bytes"))
	sample["body"] = "a readable rendering that does not carry the literal"
	rep, code := match(t, predicate, []map[string]any{sample})
	if code != 0 || !rep.Results[0].Matched {
		t.Fatalf("body_base64 is the body when both are given: code %d, %+v", code, rep.Results)
	}
}

func TestQueryMapIsEncodedAsOneParameter(t *testing.T) {
	// The value holds '&' and '=': unencoded it would read as two parameters.
	sample := map[string]any{"method": "GET", "path": "/api/items", "query": map[string]string{"filter": "a b&c=d"}}
	whole := `{"methods":["GET"],"query":[{"name":"filter","op":"contains","value":"b&c=d"}]}`
	rep, code := match(t, whole, []map[string]any{sample})
	if code != 0 || !rep.Results[0].Matched {
		t.Fatalf("the query map's value must reach the matcher whole: code %d, %+v", code, rep.Results)
	}
	split := `{"methods":["GET"],"query":[{"name":"c","op":"present"}]}`
	rep, _ = match(t, split, []map[string]any{sample})
	if rep.Results[0].Matched {
		t.Fatalf("a value must not be split into a second parameter: %+v", rep.Results[0])
	}
	// raw_query is taken as given, and wins over the map.
	sample["raw_query"] = "filter=x&c=1"
	rep, _ = match(t, split, []map[string]any{sample})
	if !rep.Results[0].Matched {
		t.Fatalf("raw_query is the query when both are given: %+v", rep.Results[0])
	}
}

// The matcher decides a path as the gateway does, in whatever case, and says that it can.
func TestAPathComparedWithoutRegardToCase(t *testing.T) {
	samples := []map[string]any{
		{"label": "as written", "method": "GET", "path": "/api/items"},
		{"label": "in capitals", "method": "GET", "path": "/API/Items"},
		{"label": "another path", "method": "GET", "path": "/apis/items"},
	}
	folded := `{"methods":["GET"],"route":{"path":{"op":"prefix","value":"/api/","ascii_case_insensitive":true}}}`
	rep, code := match(t, folded, samples)
	if code != 0 || !rep.Valid || !rep.Results[0].Matched || !rep.Results[1].Matched || rep.Results[2].Matched {
		t.Fatalf("a path compared without regard to case: code %d, %+v", code, rep)
	}
	rep, _ = match(t, `{"methods":["GET"],"route":{"path":{"op":"prefix","value":"/api/"}}}`, samples)
	if !rep.Results[0].Matched || rep.Results[1].Matched {
		t.Fatalf("without the option the case is part of the path: %+v", rep.Results)
	}
	found := false
	for _, feature := range rep.Features {
		found = found || feature == "path_case_insensitive"
	}
	if !found {
		t.Fatalf("the matcher does not say that it compares a path without regard to case: %v", rep.Features)
	}
}

// The matcher leaves a JSON body undecided where it holds half a surrogate pair, as a gateway does, and says that it can.
func TestAJSONStringWithHalfASurrogatePairIsUndecided(t *testing.T) {
	samples := []map[string]any{
		{"label": "conforming", "method": "POST", "path": "/api/confirm", "content_type": "application/json", "body": `{"key":"users/ab12/photo.jpg"}`},
		{"label": "half a pair", "method": "POST", "path": "/api/confirm", "content_type": "application/json", "body": `{"key":"users/ab12/a\ud800.jpg"}`},
		{"label": "a whole pair", "method": "POST", "path": "/api/confirm", "content_type": "application/json", "body": `{"key":"users/ab12/\ud83d\ude00.jpg"}`},
	}
	deny := `{"methods":["POST"],"body":{"representation":"payload_bytes.v1","max_inspect_bytes":65536,"on_indeterminate":"deny","json":[{"path":"key","op":"not_regex","value":"users/[0-9a-f]{4}/[^/[:cntrl:]]+"}]}}`
	rep, code := match(t, deny, samples)
	if code != 0 || !rep.Valid || rep.Results[0].Matched || !rep.Results[1].Matched || rep.Results[1].Outcome != "indeterminate" || rep.Results[2].Matched {
		t.Fatalf("code %d, %+v", code, rep.Results)
	}
	found := false
	for _, feature := range rep.Features {
		found = found || feature == "json_lone_surrogate"
	}
	if !found {
		t.Fatalf("the matcher does not say that it leaves such a body undecided: %v", rep.Features)
	}
}

// A multipart delimiter followed by spaces or tabs before CRLF is read as a delimiter by some parsers
// and as bytes of the preceding part by others (python-multipart): the matcher leaves it undecided.
func TestAMultipartDelimiterWithHorizontalWhitespaceIsUndecided(t *testing.T) {
	clean := "--XBOUND\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\nplain note\r\n--XBOUND--\r\n"
	smuggled := "--XBOUND\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\nplain note\r\n--XBOUND \r\nContent-Disposition: form-data; name=\"zzz\"\r\n\r\n!forbidden!\r\n--XBOUND--\r\n"
	samples := []map[string]any{
		{"label": "clean", "method": "POST", "path": "/api/upload", "content_type": "multipart/form-data; boundary=XBOUND", "body": clean},
		{"label": "space-padded", "method": "POST", "path": "/api/upload", "content_type": "multipart/form-data; boundary=XBOUND", "body": smuggled},
	}
	deny := `{` + uploadRoute + `,"body":{"representation":"payload_bytes.v1","max_inspect_bytes":65536,"on_indeterminate":"deny","multipart":[{"name":"caption","op":"not_regex","value":"[A-Za-z0-9 ]+"}]}}`
	rep, code := match(t, deny, samples)
	if code != 0 || !rep.Valid || rep.Results[0].Matched || !rep.Results[1].Matched || rep.Results[1].Outcome != "indeterminate" {
		t.Fatalf("code %d, %+v", code, rep.Results)
	}
	found := false
	for _, feature := range rep.Features {
		found = found || feature == "multipart_strict_boundary"
	}
	if !found {
		t.Fatalf("the matcher does not say that it refuses padded multipart delimiters: %v", rep.Features)
	}
}

func TestSampleWithUnknownFieldIsRefused(t *testing.T) {
	predicate := `{"methods":["GET"]}`
	rep, code := match(t, predicate, []map[string]any{{"method": "GET", "path": "/", "expect_matched": true}})
	if code != 1 || rep.Valid || !strings.Contains(rep.Error, "expect_matched") {
		t.Fatalf("a misspelt field must be refused by name: code %d, %+v", code, rep)
	}
	rep, code = match(t, predicate, []map[string]any{{"method": "GET", "path": "/", "body_base64": "not base64!"}})
	if code != 1 || rep.Valid || !strings.Contains(rep.Error, "body_base64") {
		t.Fatalf("a body that is not base64 must be refused: code %d, %+v", code, rep)
	}
	// What a Drost Loop exchange says of the application's answer is accepted.
	rep, code = match(t, predicate, []map[string]any{{
		"method": "GET", "path": "/", "expected_status": 200, "expected_body_contains": "ok",
		"expected_header_contains": map[string]string{"x": "y"}, "expect_match": true,
	}})
	if code != 0 || !rep.AllExpectationsPassed {
		t.Fatalf("a Loop exchange must be accepted as it is: code %d, %+v", code, rep)
	}
}

func TestReportCarriesFeaturesAndConditions(t *testing.T) {
	predicate := `{"methods":["GET"],"route":{"path":{"op":"exact","value":"/api/items"}},"query":[{"name":"a","op":"present"},{"name":"b","op":"present"}]}`
	rep, code := match(t, predicate, nil)
	if code != 0 || rep.Conditions != 4 {
		t.Fatalf("methods, route and two query conditions are four clauses: code %d, %d", code, rep.Conditions)
	}
	want := map[string]bool{"body_base64": true, "conditions": true, "indeterminate_reason": true, "query_map_encoding": true, "strict_samples": true}
	for _, feature := range rep.Features {
		delete(want, feature)
	}
	if len(want) != 0 {
		t.Fatalf("the report does not name these features: %v", want)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-features"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), `"body_base64"`) {
		t.Fatalf("-features: code %d, %s", code, stdout.String())
	}
	// It says which body matcher it decides with, so that a caller can refuse to take its word for a
	// gateway that decides with another.
	if rep.Matcher != "drost.sentry.body-matcher.v2" || !strings.Contains(stdout.String(), `"matcher": "drost.sentry.body-matcher.v2"`) {
		t.Fatalf("matcher %q, -features %s", rep.Matcher, stdout.String())
	}
}

// A sample's body is decided as a gateway decides it. Beyond the inspection
// limit that depends on the clause: conditions on the parts of an upload are
// decided on the rest of the body, a literal is not.
func TestABodyLongerThanTheLimitIsDecidedAsAGatewayDecidesIt(t *testing.T) {
	const boundary = "XbX"
	upload := func(note string) string {
		var b bytes.Buffer
		b.WriteString("--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n\r\n")
		b.Write(bytes.Repeat([]byte{0xff, 0x00, 'x'}, 30000)) // 90 kB, more than is inspected
		b.WriteString("\r\n--" + boundary + "\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n" + note + "\r\n--" + boundary + "--\r\n")
		return base64.StdEncoding.EncodeToString(b.Bytes())
	}
	samples := []map[string]any{
		{"label": "benign", "method": "POST", "path": "/api/upload", "content_type": "multipart/form-data; boundary=" + boundary, "body_base64": upload("Thanks, all good.")},
		{"label": "attack", "method": "POST", "path": "/api/upload", "content_type": "multipart/form-data; boundary=" + boundary, "body_base64": upload("x' OR pg_sleep(5)--")},
	}
	route := `"methods":["POST"],"route":{"path":{"op":"exact","value":"/api/upload"}}`
	field, _ := match(t, `{`+route+`,"body":{"representation":"payload_bytes.v1","max_inspect_bytes":65536,"on_indeterminate":"deny",
		"multipart":[{"name":"note","op":"not_regex","value":"[A-Za-z0-9 .,-]{0,80}"}]}}`, samples)
	if !field.Valid || len(field.Results) != 2 {
		t.Fatalf("report %+v", field)
	}
	if benign, attack := field.Results[0], field.Results[1]; benign.Outcome != "no_match" || benign.Matched || !benign.BodyStreamed ||
		attack.Outcome != "match" || !attack.Matched || !attack.BodyStreamed {
		t.Fatalf("a field of a long upload: benign %+v, attack %+v", benign, attack)
	}
	literal, _ := match(t, `{`+route+`,"body":{"representation":"payload_bytes.v1","max_inspect_bytes":65536,"on_indeterminate":"deny",
		"literals":[{"text":"pg_sleep"}]}}`, samples)
	for _, result := range literal.Results {
		if result.Outcome != "indeterminate" || !result.Matched || result.BodyStreamed || len(result.Reasons) != 1 || result.Reasons[0] != "body:over_budget" {
			t.Fatalf("a literal beyond the limit: %+v", result)
		}
	}
}

func TestFailedExpectationExitsThree(t *testing.T) {
	predicate := `{"methods":["GET"]}`
	rep, code := match(t, predicate, []map[string]any{{"method": "POST", "path": "/", "expect_match": true}})
	if code != 3 || rep.AllExpectationsPassed || rep.FailedExpectations != 1 {
		t.Fatalf("a failed expectation exits 3: code %d, %+v", code, rep)
	}
}
