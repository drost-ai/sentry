package bodymatch_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/bodymatch"
	"github.com/drost-ai/sentry/internal/contract"
)

func TestMultipartBinarySiblingAndAllowlists(t *testing.T) {
	const boundary = "----SentryTestBoundary88"
	ct := "multipart/form-data; boundary=" + boundary
	pngBytes := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe, 0x80}

	makeUpload := func(title []byte, extraFolder string) []byte {
		var b bytes.Buffer
		b.WriteString("--" + boundary + "\r\n")
		b.WriteString("Content-Disposition: form-data; name=\"photo\"; filename=\"pic.png\"\r\n")
		b.WriteString("Content-Type: image/png\r\n\r\n")
		b.Write(pngBytes)
		b.WriteString("\r\n--" + boundary + "\r\n")
		b.WriteString("Content-Disposition: form-data; name=\"title\"\r\n\r\n")
		b.Write(title)
		b.WriteString("\r\n--" + boundary + "\r\n")
		b.WriteString("Content-Disposition: form-data; name=\"folder\"\r\n\r\navatars\r\n")
		if extraFolder != "" {
			b.WriteString("--" + boundary + "\r\n")
			b.WriteString("Content-Disposition: form-data; name=\"folder\"\r\n\r\n" + extraFolder + "\r\n")
		}
		b.WriteString("--" + boundary + "--\r\n")
		return b.Bytes()
	}

	// 1. Regex on title + allowlist not_regex on folder, alongside binary PNG photo.
	titleMatcher, err := bodymatch.New(&contract.CompiledBody{
		Representation:  contract.RepresentationPayloadBytes,
		Matcher:         contract.BodyMatcherVersion,
		Mode:            contract.InspectModePreForward,
		MaxInspectBytes: 65536,
		OnIndeterminate: contract.BodyIndeterminateDeny,
		Multipart: []contract.MultipartCondition{
			{Name: "title", Op: "regex", Value: `\b(insert\s+into|union\s+select|update\s+app_)\b`, CaseInsensitive: true},
		},
	})
	if err != nil {
		t.Fatalf("compile titleMatcher: %v", err)
	}

	benignBody := makeUpload([]byte("Trip to O'Connor's beach!"), "")
	if res := titleMatcher.Match(&bodymatch.Body{Prefix: benignBody, Complete: true, ContentType: ct}); res.Outcome != contract.InspectNoMatch {
		t.Fatalf("benign binary PNG upload should be determinate no_match, got %+v", res)
	}

	exploitBody := makeUpload([]byte("nice'); INSERT INTO app_sessions VALUES ('x')--"), "")
	if res := titleMatcher.Match(&bodymatch.Body{Prefix: exploitBody, Complete: true, ContentType: ct}); res.Outcome != contract.InspectMatch {
		t.Fatalf("exploit binary PNG upload should determinately match, got %+v", res)
	}

	// 2. Allowlist not_regex on folder catches repeated multipart part smuggling and invalid UTF-8 in targeted part.
	folderAllowlist, err := bodymatch.New(&contract.CompiledBody{
		Representation:  contract.RepresentationPayloadBytes,
		Matcher:         contract.BodyMatcherVersion,
		Mode:            contract.InspectModePreForward,
		MaxInspectBytes: 65536,
		OnIndeterminate: contract.BodyIndeterminatePass,
		Multipart: []contract.MultipartCondition{
			{Name: "folder", Op: "not_regex", Value: `[a-z0-9_-]{1,32}`},
		},
	})
	if err != nil {
		t.Fatalf("compile folderAllowlist: %v", err)
	}
	if res := folderAllowlist.Match(&bodymatch.Body{Prefix: benignBody, Complete: true, ContentType: ct}); res.Outcome != contract.InspectNoMatch {
		t.Fatalf("clean folder should conform, got %+v", res)
	}
	polluted := makeUpload([]byte("ok"), "../../etc/passwd")
	if res := folderAllowlist.Match(&bodymatch.Body{Prefix: polluted, Complete: true, ContentType: ct}); res.Outcome != contract.InspectMatch {
		t.Fatalf("repeated multipart part pollution must determinately match (deny), got %+v", res)
	}

	// Non-UTF8 bytes inside an allowlisted part itself determinately fail not_regex (never bypassed by on_indeterminate=pass).
	var badFolder bytes.Buffer
	badFolder.WriteString("--" + boundary + "\r\nContent-Disposition: form-data; name=\"folder\"\r\n\r\n")
	badFolder.Write([]byte{0xff, 0xfe, 'a'})
	badFolder.WriteString("\r\n--" + boundary + "--\r\n")
	if res := folderAllowlist.Match(&bodymatch.Body{Prefix: badFolder.Bytes(), Complete: true, ContentType: ct}); res.Outcome != contract.InspectMatch {
		t.Fatalf("non-UTF-8 inside allowlisted part must determinately match, got %+v", res)
	}

	// 3. Malformed multipart framing on complete body returns indeterminate malformed_multipart.
	if res := titleMatcher.Match(&bodymatch.Body{Prefix: []byte("--wrongboundary\r\njunk"), Complete: true, ContentType: ct}); res.Outcome != contract.InspectIndeterminate || res.Reason != contract.InspectMalformedMultipart {
		t.Fatalf("expected indeterminate malformed_multipart, got %+v", res)
	}
}

func TestJSONStructuredAllowlistAndAmbiguity(t *testing.T) {
	m, err := bodymatch.New(&contract.CompiledBody{
		Representation:  contract.RepresentationPayloadBytes,
		Matcher:         contract.BodyMatcherVersion,
		Mode:            contract.InspectModePreForward,
		MaxInspectBytes: 65536,
		OnIndeterminate: contract.BodyIndeterminateDeny,
		JSON: []contract.JSONCondition{
			{Path: "document_key", Op: "not_regex", Value: `uploads/[A-Za-z0-9._-]{1,64}`},
		},
	})
	if err != nil {
		t.Fatalf("compile json matcher: %v", err)
	}

	// Clean scalar passes.
	if res := m.Match(&bodymatch.Body{Prefix: []byte(`{"document_key":"uploads/photo_01.png"}`), Complete: true, ContentType: "application/json"}); res.Outcome != contract.InspectNoMatch {
		t.Fatalf("clean document_key should pass, got %+v", res)
	}
	// Path traversal fails allowlist -> Match.
	if res := m.Match(&bodymatch.Body{Prefix: []byte(`{"document_key":"uploads/../../etc/passwd"}`), Complete: true, ContentType: "application/json"}); res.Outcome != contract.InspectMatch {
		t.Fatalf("traversal document_key must match, got %+v", res)
	}
	// NoSQLi / type-confusion object or null at scalar path fails allowlist -> Match.
	if res := m.Match(&bodymatch.Body{Prefix: []byte(`{"document_key":{"$ne":""}}`), Complete: true, ContentType: "application/json"}); res.Outcome != contract.InspectMatch {
		t.Fatalf("object value at allowlisted path must match, got %+v", res)
	}
	if res := m.Match(&bodymatch.Body{Prefix: []byte(`{"document_key":null}`), Complete: true, ContentType: "application/json"}); res.Outcome != contract.InspectMatch {
		t.Fatalf("null value at allowlisted path must match, got %+v", res)
	}
	// Content-Type spoofing (text/plain carrying JSON) still inspects and matches!
	if res := m.Match(&bodymatch.Body{Prefix: []byte(`{"document_key":"../secret"}`), Complete: true, ContentType: "text/plain"}); res.Outcome != contract.InspectMatch {
		t.Fatalf("spoofed text/plain with JSON payload must match, got %+v", res)
	}
	// Duplicate JSON key smuggling returns indeterminate duplicate_json_key!
	if res := m.Match(&bodymatch.Body{Prefix: []byte(`{"document_key":"uploads/ok.png","document_key":"../evil"}`), Complete: true, ContentType: "application/json"}); res.Outcome != contract.InspectIndeterminate || res.Reason != contract.InspectDuplicateJSONKey {
		t.Fatalf("duplicate JSON keys must be indeterminate duplicate_json_key, got %+v", res)
	}
	// A multipart upload to a route whose clause has only a JSON group is in an encoding the clause has no
	// group for. The field could be in it: it is undecided, whatever its length, and not let by.
	largeMP := []byte("------Bound\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n" + strings.Repeat("A", 1024))
	if res := m.Match(&bodymatch.Body{Prefix: largeMP, Complete: false, Stop: contract.InspectStopLimit, ContentType: "multipart/form-data; boundary=----Bound"}); res.Outcome != contract.InspectIndeterminate || res.Reason != contract.InspectUnexpectedContentType {
		t.Fatalf("a multipart request on a JSON-only clause should be undecided, got %+v", res)
	}

	// Array fan-out check: items.id must all be numeric.
	arrMatcher, err := bodymatch.New(&contract.CompiledBody{
		Representation:  contract.RepresentationPayloadBytes,
		Matcher:         contract.BodyMatcherVersion,
		Mode:            contract.InspectModePreForward,
		MaxInspectBytes: 65536,
		OnIndeterminate: contract.BodyIndeterminateDeny,
		JSON: []contract.JSONCondition{
			{Path: "items.id", Op: "not_regex", Value: `[0-9]{1,12}`},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res := arrMatcher.Match(&bodymatch.Body{Prefix: []byte(`{"items":[{"id":"10"},{"id":"25"}]}`), Complete: true, ContentType: "application/json"}); res.Outcome != contract.InspectNoMatch {
		t.Fatalf("all-numeric items.id should pass, got %+v", res)
	}
	if res := arrMatcher.Match(&bodymatch.Body{Prefix: []byte(`{"items":[{"id":"10"},{"id":"25 OR 1=1"}]}`), Complete: true, ContentType: "application/json"}); res.Outcome != contract.InspectMatch {
		t.Fatalf("smuggled second array item must match, got %+v", res)
	}
}

func TestMultipartParserDifferentialSmugglingFailsClosed(t *testing.T) {
	const boundary = "----SentryDifferential77"
	ct := "multipart/form-data; boundary=" + boundary

	m, err := bodymatch.New(&contract.CompiledBody{
		Representation:  contract.RepresentationPayloadBytes,
		Matcher:         contract.BodyMatcherVersion,
		Mode:            contract.InspectModePreForward,
		MaxInspectBytes: 65536,
		OnIndeterminate: contract.BodyIndeterminateDeny,
		Multipart: []contract.MultipartCondition{
			{Name: "title", Op: "contains", Value: "DROP TABLE", CaseInsensitive: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	assertIndet := func(label string, b *bodymatch.Body) {
		t.Helper()
		res := m.Match(b)
		if res.Outcome != contract.InspectIndeterminate || res.Reason != contract.InspectMalformedMultipart {
			t.Fatalf("%s: expected indeterminate malformed_multipart, got %+v", label, res)
		}
	}

	// 1. Duplicate Content-Disposition headers in a single MIME part (Go [0] vs Python [-1]).
	dupCD := []byte("--" + boundary + "\r\n" +
		"Content-Disposition: form-data; name=\"benign\"\r\n" +
		"Content-Disposition: form-data; name=\"title\"\r\n\r\n" +
		"hello'; DROP TABLE users--\r\n--" + boundary + "--\r\n")
	assertIndet("duplicate Content-Disposition headers", &bodymatch.Body{Prefix: dupCD, Complete: true, ContentType: ct})

	// 2. Duplicate name parameters in a single Content-Disposition header.
	dupParam := []byte("--" + boundary + "\r\n" +
		"Content-Disposition: form-data; name=\"benign\"; name=\"title\"\r\n\r\n" +
		"hello'; DROP TABLE users--\r\n--" + boundary + "--\r\n")
	assertIndet("duplicate name parameter", &bodymatch.Body{Prefix: dupParam, Complete: true, ContentType: ct})

	// 3. RFC 5987 name*= extended parameter smuggling.
	nameStar := []byte("--" + boundary + "\r\n" +
		"Content-Disposition: form-data; name*=UTF-8''title\r\n\r\n" +
		"hello'; DROP TABLE users--\r\n--" + boundary + "--\r\n")
	assertIndet("RFC 5987 name*= parameter", &bodymatch.Body{Prefix: nameStar, Complete: true, ContentType: ct})

	// 4. Outer Content-Type non-UTF-8 charset smuggling (e.g., utf-16le / ibm037 / latin1).
	cleanBody := []byte("--" + boundary + "\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhi\r\n--" + boundary + "--\r\n")
	assertIndet("outer non-UTF-8 charset", &bodymatch.Body{Prefix: cleanBody, Complete: true, ContentType: ct + "; charset=utf-16le"})

	// 5. Inner part Content-Type non-UTF-8 charset smuggling.
	innerCharset := []byte("--" + boundary + "\r\n" +
		"Content-Disposition: form-data; name=\"title\"\r\n" +
		"Content-Type: text/plain; charset=ibm037\r\n\r\nhi\r\n--" + boundary + "--\r\n")
	assertIndet("inner non-UTF-8 charset", &bodymatch.Body{Prefix: innerCharset, Complete: true, ContentType: ct})

	// 6. RFC 7578 _charset_ part smuggling.
	charsetPart := []byte("--" + boundary + "\r\n" +
		"Content-Disposition: form-data; name=\"_charset_\"\r\n\r\nutf-16le\r\n" +
		"--" + boundary + "\r\n" +
		"Content-Disposition: form-data; name=\"title\"\r\n\r\nhi\r\n--" + boundary + "--\r\n")
	assertIndet("_charset_ non-UTF-8 part", &bodymatch.Body{Prefix: charsetPart, Complete: true, ContentType: ct})

	// 7. Content-Transfer-Encoding: quoted-printable / base64 smuggling (verified via NextRawPart).
	cteQP := []byte("--" + boundary + "\r\n" +
		"Content-Disposition: form-data; name=\"title\"\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n\r\n=44=52=4F=50\r\n--" + boundary + "--\r\n")
	assertIndet("Content-Transfer-Encoding quoted-printable", &bodymatch.Body{Prefix: cteQP, Complete: true, ContentType: ct})

	// 8. Duplicate Content-Type HTTP headers on the request: which one the application reads cannot be told.
	if res := m.Match(&bodymatch.Body{Prefix: cleanBody, Complete: true, ContentType: "text/plain", ContentTypes: []string{"text/plain", ct}}); res.Outcome != contract.InspectIndeterminate || res.Reason != contract.InspectUnexpectedContentType {
		t.Fatalf("duplicate Content-Type request headers: expected indeterminate unexpected_content_type, got %+v", res)
	}

	// 9. Explicit charset=utf-8 and WebKitFormBoundary names containing "Boundary" remain clean and pass!
	webkitBody := bytes.ReplaceAll(cleanBody, []byte(boundary), []byte("----WebKitFormBoundary7MA4YWxkTrZu0gW"))
	if res := m.Match(&bodymatch.Body{Prefix: webkitBody, Complete: true, ContentType: "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW; charset=utf-8"}); res.Outcome != contract.InspectNoMatch {
		t.Fatalf("WebKitFormBoundary + explicit utf-8 charset should remain valid no_match, got %+v", res)
	}
	// 10. Duplicate boundary=...; boundary=... parameters are rejected by ParseMediaType as malformed_multipart.
	assertIndet("duplicate boundary parameter", &bodymatch.Body{Prefix: cleanBody, Complete: true, ContentType: ct + "; boundary=evil"})
}
