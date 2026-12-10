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

	makeUpload := func(caption []byte, extraFolder string) []byte {
		var b bytes.Buffer
		b.WriteString("--" + boundary + "\r\n")
		b.WriteString("Content-Disposition: form-data; name=\"photo\"; filename=\"pic.png\"\r\n")
		b.WriteString("Content-Type: image/png\r\n\r\n")
		b.Write(pngBytes)
		b.WriteString("\r\n--" + boundary + "\r\n")
		b.WriteString("Content-Disposition: form-data; name=\"caption\"\r\n\r\n")
		b.Write(caption)
		b.WriteString("\r\n--" + boundary + "\r\n")
		b.WriteString("Content-Disposition: form-data; name=\"folder\"\r\n\r\navatars\r\n")
		if extraFolder != "" {
			b.WriteString("--" + boundary + "\r\n")
			b.WriteString("Content-Disposition: form-data; name=\"folder\"\r\n\r\n" + extraFolder + "\r\n")
		}
		b.WriteString("--" + boundary + "--\r\n")
		return b.Bytes()
	}

	// 1. Regex on caption + allowlist not_regex on folder, alongside binary PNG photo.
	captionMatcher, err := bodymatch.New(&contract.CompiledBody{
		Representation:  contract.RepresentationPayloadBytes,
		Matcher:         contract.BodyMatcherVersion,
		Mode:            contract.InspectModePreForward,
		MaxInspectBytes: 65536,
		OnIndeterminate: contract.BodyIndeterminateDeny,
		Multipart: []contract.MultipartCondition{
			{Name: "caption", Op: "regex", Value: `\b(insert\s+into|union\s+select|update\s+studio_)\b`, CaseInsensitive: true},
		},
	})
	if err != nil {
		t.Fatalf("compile captionMatcher: %v", err)
	}

	benignBody := makeUpload([]byte("Trip to O'Connor's beach!"), "")
	if res := captionMatcher.Match(&bodymatch.Body{Prefix: benignBody, Complete: true, ContentType: ct}); res.Outcome != contract.InspectNoMatch {
		t.Fatalf("benign binary PNG upload should be determinate no_match, got %+v", res)
	}

	exploitBody := makeUpload([]byte("nice'); INSERT INTO studio_sessions VALUES ('x')--"), "")
	if res := captionMatcher.Match(&bodymatch.Body{Prefix: exploitBody, Complete: true, ContentType: ct}); res.Outcome != contract.InspectMatch {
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
	if res := captionMatcher.Match(&bodymatch.Body{Prefix: []byte("--wrongboundary\r\njunk"), Complete: true, ContentType: ct}); res.Outcome != contract.InspectIndeterminate || res.Reason != contract.InspectMalformedMultipart {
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
			{Path: "storage_key", Op: "not_regex", Value: `uploads/[A-Za-z0-9._-]{1,64}`},
		},
	})
	if err != nil {
		t.Fatalf("compile json matcher: %v", err)
	}

	// Clean scalar passes.
	if res := m.Match(&bodymatch.Body{Prefix: []byte(`{"storage_key":"uploads/photo_01.png"}`), Complete: true, ContentType: "application/json"}); res.Outcome != contract.InspectNoMatch {
		t.Fatalf("clean storage_key should pass, got %+v", res)
	}
	// Path traversal fails allowlist -> Match.
	if res := m.Match(&bodymatch.Body{Prefix: []byte(`{"storage_key":"uploads/../../etc/passwd"}`), Complete: true, ContentType: "application/json"}); res.Outcome != contract.InspectMatch {
		t.Fatalf("traversal storage_key must match, got %+v", res)
	}
	// NoSQLi / type-confusion object or null at scalar path fails allowlist -> Match.
	if res := m.Match(&bodymatch.Body{Prefix: []byte(`{"storage_key":{"$ne":""}}`), Complete: true, ContentType: "application/json"}); res.Outcome != contract.InspectMatch {
		t.Fatalf("object value at allowlisted path must match, got %+v", res)
	}
	if res := m.Match(&bodymatch.Body{Prefix: []byte(`{"storage_key":null}`), Complete: true, ContentType: "application/json"}); res.Outcome != contract.InspectMatch {
		t.Fatalf("null value at allowlisted path must match, got %+v", res)
	}
	// Content-Type spoofing (text/plain carrying JSON) still inspects and matches!
	if res := m.Match(&bodymatch.Body{Prefix: []byte(`{"storage_key":"../secret"}`), Complete: true, ContentType: "text/plain"}); res.Outcome != contract.InspectMatch {
		t.Fatalf("spoofed text/plain with JSON payload must match, got %+v", res)
	}
	// Duplicate JSON key smuggling returns indeterminate duplicate_json_key!
	if res := m.Match(&bodymatch.Body{Prefix: []byte(`{"storage_key":"uploads/ok.png","storage_key":"../evil"}`), Complete: true, ContentType: "application/json"}); res.Outcome != contract.InspectIndeterminate || res.Reason != contract.InspectDuplicateJSONKey {
		t.Fatalf("duplicate JSON keys must be indeterminate duplicate_json_key, got %+v", res)
	}
	// Unrelated large truncated multipart upload returns NoMatch on a JSON-only clause.
	largeMP := []byte("------Bound\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n" + strings.Repeat("A", 1024))
	if res := m.Match(&bodymatch.Body{Prefix: largeMP, Complete: false, Stop: contract.InspectStopLimit, ContentType: "multipart/form-data; boundary=----Bound"}); res.Outcome != contract.InspectNoMatch {
		t.Fatalf("unrelated truncated multipart request on JSON-only matcher should be no_match, got %+v", res)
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
