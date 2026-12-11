package bodymatch_test

import (
	"testing"

	"github.com/drost-ai/sentry/internal/bodymatch"
	"github.com/drost-ai/sentry/internal/contract"
)

const (
	jsonType   = "application/json"
	unexpected = contract.InspectUnexpectedContentType
	bom        = "\xef\xbb\xbf"
)

// keyShape holds `document_key` to a shape in the groups given.
func keyShape(t *testing.T, onIndeterminate string, groups ...string) *bodymatch.Matcher {
	return compiled(t, onIndeterminate, func(b *contract.CompiledBody) {
		for _, group := range groups {
			switch group {
			case "json":
				b.JSON = []contract.JSONCondition{{Path: "document_key", Op: "not_regex", Value: `docs/[A-Za-z0-9._;%-]{1,64}`}}
			case "form":
				b.Form = []contract.FormCondition{{Name: "document_key", Op: "not_regex", Value: `docs/[A-Za-z0-9._;%-]{1,64}`}}
			case "multipart":
				b.Multipart = []contract.MultipartCondition{{Name: "document_key", Op: "not_regex", Value: `docs/[A-Za-z0-9._;%-]{1,64}`}}
			}
		}
	})
}

// A clause may hold one field to one rule in each encoding a route reads. A
// body is in one encoding, and only the group for it reads the body: before,
// every group read every body it could, so a field was present to one group
// and absent to the next, and a body no group took for its own was let by.
func TestOneGroupReadsABodyAndABodyNoGroupReadsIsUndecided(t *testing.T) {
	const traversal = `{"document_key":"docs/../../etc/passwd"}`
	alone, both := keyShape(t, contract.BodyIndeterminateDeny, "json"), keyShape(t, contract.BodyIndeterminateDeny, "json", "form")
	for _, c := range []bodyCase{
		// JSON, however it is labelled: an application may parse the body without looking at the label.
		{"the attack as JSON", jsonType, traversal, match, ""},
		{"the attack as JSON, labelled text/plain", "text/plain", traversal, match, ""},
		{"the attack as JSON, with no content type", "", traversal, match, ""},
		{"a conforming key as JSON, with no content type", "", `{"document_key":"docs/a;b%20c.pdf"}`, noMatch, ""},
		// JSON behind a byte-order mark, which a parser that sniffs the encoding reads. The strict reader
		// here does not, and it must not be taken for a form or for nothing: it was, and passed.
		{"the attack behind a UTF-8 mark, labelled text/plain", "text/plain", bom + traversal, undecide, contract.InspectMalformedJSON},
		{"the same, labelled application/octet-stream", "application/octet-stream", bom + traversal, undecide, contract.InspectMalformedJSON},
		{"the same, with no content type", "", bom + traversal, undecide, contract.InspectMalformedJSON},
		{"the same, labelled JSON", jsonType, bom + traversal, undecide, contract.InspectMalformedJSON},
		{"the attack in UTF-16 big-endian, labelled text/plain", "text/plain", "\x00{\x00\"\x00d\x00\"\x00}", undecide, contract.InspectMalformedJSON},
		{"the attack behind a UTF-16 mark, with no content type", "", "\xfe\xff\x00{\x00}", undecide, contract.InspectInvalidUTF8},
		// Not JSON, and labelled as something no group reads.
		{"form fields labelled text/plain", "text/plain", "document_key=docs/../../etc/passwd", undecide, unexpected},
		{"plain text", "text/plain", "hello", undecide, unexpected},
		{"XML", "application/xml", "<a/>", undecide, unexpected},
	} {
		c.run(t, both)
	}
	// With the JSON group alone, the same bodies are as undecided or as matched as they were with both.
	for _, c := range []bodyCase{
		{"the attack behind a UTF-8 mark, labelled text/plain", "text/plain", bom + traversal, undecide, contract.InspectMalformedJSON},
		{"the attack as JSON, labelled text/plain", "text/plain", traversal, match, ""},
		{"plain text", "text/plain", "hello", undecide, unexpected},
		// An encoding the clause has no group for: the field may be in it, and has not been held to anything.
		{"the attack as a form", form, "document_key=docs/../../etc/passwd", undecide, unexpected},
		{"the attack as a form, with no content type", "", "document_key=docs/../../etc/passwd", undecide, unexpected},
		{"a multipart body", mpType, notePart("x") + "\r\n" + mpClose, undecide, unexpected},
	} {
		c.run(t, alone)
	}
	// With a group for the form, the form is read and decided.
	for _, c := range []bodyCase{
		{"the attack as a form", form, "document_key=docs/../../etc/passwd", match, ""},
		{"the attack as a form, with no content type", "", "document_key=docs/../../etc/passwd", match, ""},
		{"a conforming key as a form", form, "document_key=docs/a.pdf&x=1", noMatch, ""},
		{"a multipart body", mpType, notePart("x") + "\r\n" + mpClose, undecide, unexpected},
		{"parts with no content type to say where they end", "", notePart("x") + "\r\n" + mpClose, undecide, unexpected},
	} {
		c.run(t, both)
	}
	// A clause with no JSON group at all does not take JSON behind a byte-order mark for a form with no such
	// field: the body is in an encoding the clause has no group for.
	formOnly := keyShape(t, contract.BodyIndeterminateDeny, "form")
	for _, c := range []bodyCase{
		{"JSON behind a UTF-8 mark, with no content type, and no JSON group", "", bom + traversal, undecide, unexpected},
		{"JSON behind a UTF-16 mark, labelled text/plain, and no JSON group", "text/plain", "\xff\xfe{\x00}\x00", undecide, unexpected},
		{"JSON with no content type, and no JSON group", "", traversal, undecide, unexpected},
	} {
		c.run(t, formOnly)
	}
	all := keyShape(t, contract.BodyIndeterminateDeny, "json", "form", "multipart")
	bodyCase{"parts with no boundary declared, and a group for parts", "", notePart("x") + "\r\n" + mpClose, undecide, contract.InspectMalformedMultipart}.run(t, all)
	// A clause that passes what it cannot decide passes these, as it says. What it can decide it still decides.
	lenient := keyShape(t, contract.BodyIndeterminatePass, "json", "form")
	bodyCase{"the attack as JSON, under a clause that passes the undecided", "text/plain", traversal, match, ""}.run(t, lenient)
	if res := lenient.Match(&bodymatch.Body{Prefix: []byte("hello"), Complete: true, ContentType: "text/plain"}); res.Outcome != undecide {
		t.Fatalf("plain text under a lenient clause is still undecided to the matcher: %+v", res)
	}
}

// A JSON body with no content type was read as JSON and then again as a
// form. Its punctuation made a malformed form of it, and a field that was
// there was absent to the form group.
func TestAnUntypedJSONBodyIsNotAlsoReadAsAForm(t *testing.T) {
	shape := compiled(t, contract.BodyIndeterminateDeny, func(b *contract.CompiledBody) {
		b.JSON = []contract.JSONCondition{{Path: "note", Op: "not_regex", Value: `[A-Za-z0-9 .,;%-]{0,80}`}}
		b.Form = []contract.FormCondition{{Name: "note", Op: "not_regex", Value: `[A-Za-z0-9 .,;%-]{0,80}`}}
	})
	for _, c := range []bodyCase{
		{"a note with a semicolon", "", `{"note": "alpha; beta"}`, noMatch, ""},
		{"a note with a percent sign", "", `{"note": "100% ok"}`, noMatch, ""},
		{"a note outside its shape", "", `{"note": "x' OR 1=1"}`, match, ""},
	} {
		c.run(t, shape)
	}
	required := compiled(t, contract.BodyIndeterminateDeny, func(b *contract.CompiledBody) {
		b.JSON = []contract.JSONCondition{{Path: "token", Op: "absent"}}
		b.Form = []contract.FormCondition{{Name: "token", Op: "absent"}}
	})
	for _, c := range []bodyCase{
		{"the token is there, in JSON with no content type", "", `{"token": "ok"}`, noMatch, ""},
		{"the token is there, in JSON", jsonType, `{"token": "ok"}`, noMatch, ""},
		{"the token is there, in a form", form, "token=ok", noMatch, ""},
		{"no token, in JSON", jsonType, `{"other": 1}`, match, ""},
		{"no token, in a form with no content type", "", "other=1", match, ""},
		// No body at all carries no token in any encoding, whatever the request says its body would have been.
		{"no body, and no content type", "", "", match, ""},
		{"no body, labelled text/plain", "text/plain", "", match, ""},
		{"no body, labelled as a form", form, "", match, ""},
		// A body said to be JSON with nothing in it is no JSON.
		{"no body, labelled JSON", jsonType, "", undecide, contract.InspectMalformedJSON},
		// And a body in an encoding the clause has no group for may carry it: undecided.
		{"a token in plain text", "text/plain", "token=ok", undecide, unexpected},
	} {
		c.run(t, required)
	}
	// A clause that asks for a shape, and not for a field to be there, matches nothing in a request with no body.
	for _, ct := range []string{"", "text/plain", form} {
		bodyCase{"no body under a shape (" + ct + ")", ct, "", noMatch, ""}.run(t, shape)
	}
}
