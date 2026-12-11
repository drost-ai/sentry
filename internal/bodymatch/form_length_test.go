package bodymatch_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/bodymatch"
	"github.com/drost-ai/sentry/internal/contract"
)

func compiled(t *testing.T, onIndeterminate string, with func(*contract.CompiledBody)) *bodymatch.Matcher {
	t.Helper()
	b := &contract.CompiledBody{Representation: contract.RepresentationPayloadBytes, Matcher: contract.BodyMatcherVersion,
		Mode: contract.InspectModePreForward, MaxInspectBytes: 65536, OnIndeterminate: onIndeterminate}
	with(b)
	if err := b.Validate(); err != nil {
		t.Fatalf("the clause is not valid: %v", err)
	}
	m, err := bodymatch.New(b)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return m
}

type bodyCase struct {
	name, contentType, body string
	outcome, reason         string
}

func (c bodyCase) run(t *testing.T, m *bodymatch.Matcher) {
	t.Helper()
	res := m.Match(&bodymatch.Body{Prefix: []byte(c.body), Complete: true, ContentType: c.contentType})
	if res.Outcome != c.outcome || res.Reason != c.reason {
		t.Errorf("%s: got %s %q, want %s %q", c.name, res.Outcome, res.Reason, c.outcome, c.reason)
	}
}

const (
	form     = "application/x-www-form-urlencoded"
	match    = contract.InspectMatch
	noMatch  = contract.InspectNoMatch
	undecide = contract.InspectIndeterminate
)

// A form condition holds a field of an application/x-www-form-urlencoded body
// to a shape, every time the field occurs, and fails closed on a body that
// frameworks would not all read the same way.
func TestFormFieldAllowlist(t *testing.T) {
	m := compiled(t, contract.BodyIndeterminateDeny, func(b *contract.CompiledBody) {
		b.Form = []contract.FormCondition{{Name: "note", Op: "not_regex", Value: `[A-Za-z0-9 .,-]{0,80}`}}
	})
	for _, c := range []bodyCase{
		{"a conforming value", form, "note=Thanks+for+the+order.&qty=2", noMatch, ""},
		{"the field left out", form, "qty=2", noMatch, ""},
		{"an empty body", form, "", noMatch, ""},
		{"a value outside the shape", form, "note=x%27+OR+1%3D1--", match, ""},
		{"the field twice, the bad one last", form, "note=fine&note=x%27+OR+1%3D1", match, ""},
		{"the field twice, the bad one first", form, "note=x%27+OR+1%3D1&note=fine", match, ""},
		{"an escaped name", form, "n%6fte=x%27+OR+1%3D1", match, ""},
		{"a charset parameter", form + "; charset=UTF-8", "note=x%27", match, ""},
		{"no content type: some frameworks read the body as a form", "", "note=x%27+OR+1%3D1", match, ""},
		{"a field whose name only resembles it", form, "note2=x%27&Note=x%27", noMatch, ""},
		{"bytes that are not UTF-8 in the value", form, "note=%ff%fe", match, ""},
		// What frameworks do not agree on is not decided.
		{"a semicolon, which some frameworks split on", form, "qty=2;note=x%27", undecide, contract.InspectMalformedForm},
		{"an escape that is not one", form, "note=%zz", undecide, contract.InspectMalformedForm},
		{"a NUL in a name", form, "no%00te=x", undecide, contract.InspectMalformedForm},
		{"a charset that is not UTF-8", form + "; charset=utf-7", "note=x+ACc-", undecide, contract.InspectMalformedForm},
		{"more fields than are examined", form, strings.Repeat("a=1&", contract.MaxFormParams) + "note=x%27", undecide, contract.InspectMalformedForm},
		// The same field sent in an encoding the clause has no group for has not been held to anything:
		// the clause does not let it by as if it had.
		{"a JSON body", "application/json", `{"note":"x' OR 1=1"}`, undecide, contract.InspectUnexpectedContentType},
		{"a multipart body", "multipart/form-data; boundary=X", "--X\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nx'\r\n--X--\r\n", undecide, contract.InspectUnexpectedContentType},
	} {
		c.run(t, m)
	}

	// A body cut off by the inspection limit: a field that was seen whole and does not conform
	// decides it, and a body whose seen fields all conform does not, because the field may come again.
	long := "note=fine&pad=" + strings.Repeat("a", 70000)
	if res := m.Match(&bodymatch.Body{Prefix: []byte(long), Complete: false, Stop: contract.InspectStopLimit, ContentType: form}); res.Outcome != undecide || res.Reason != contract.InspectOverBudget {
		t.Errorf("a conforming field in a body cut off: got %+v", res)
	}
	if res := m.Match(&bodymatch.Body{Prefix: []byte("note=x%27&pad=" + strings.Repeat("a", 70000)), Complete: false, Stop: contract.InspectStopLimit, ContentType: form}); res.Outcome != match {
		t.Errorf("a field outside the shape, seen whole before the cut: got %+v", res)
	}
	// The last field of a cut body may itself be cut: it is not judged.
	if res := m.Match(&bodymatch.Body{Prefix: []byte("qty=2&note=fin"), Complete: false, Stop: contract.InspectStopLimit, ContentType: form}); res.Outcome != undecide {
		t.Errorf("a field cut off mid-value: got %+v", res)
	}
}

// The three structured groups of one clause are alternatives: the same field
// is held to the same rule in each encoding a route accepts.
func TestOneClauseCoversAFieldInEveryEncoding(t *testing.T) {
	shape := `[A-Za-z0-9 .,-]{0,80}`
	m := compiled(t, contract.BodyIndeterminateDeny, func(b *contract.CompiledBody) {
		b.Multipart = []contract.MultipartCondition{{Name: "note", Op: "not_regex", Value: shape}}
		b.Form = []contract.FormCondition{{Name: "note", Op: "not_regex", Value: shape}}
		b.JSON = []contract.JSONCondition{{Path: "note", Op: "not_regex", Value: shape}}
	})
	multipart := func(v string) string {
		return "--X\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n" + v + "\r\n--X--\r\n"
	}
	for _, c := range []bodyCase{
		{"bad, as multipart", "multipart/form-data; boundary=X", multipart("x' OR 1=1"), match, ""},
		{"bad, as a form", form, "note=x%27+OR+1%3D1", match, ""},
		{"bad, as JSON", "application/json", `{"note":"x' OR 1=1"}`, match, ""},
		{"fine, as multipart", "multipart/form-data; boundary=X", multipart("Thanks."), noMatch, ""},
		{"fine, as a form", form, "note=Thanks.", noMatch, ""},
		{"fine, as JSON", "application/json", `{"note":"Thanks."}`, noMatch, ""},
	} {
		c.run(t, m)
	}
}

// longer_than is a length limit that costs no pattern instructions, so a
// clause never needs a small inspection limit to bound a field.
func TestLongerThanInEveryStructuredGroup(t *testing.T) {
	long, short := strings.Repeat("k", 256), strings.Repeat("k", 255)
	inJSON := compiled(t, contract.BodyIndeterminateDeny, func(b *contract.CompiledBody) {
		b.JSON = []contract.JSONCondition{{Path: "document_key", Op: "longer_than", Value: "255"}}
	})
	// The body may be as long as it likes: only the field is measured.
	padding := `,"description":"` + strings.Repeat("d", 4000) + `"}`
	for _, c := range []bodyCase{
		{"a key of 255 bytes in a long body", "application/json", `{"document_key":"` + short + `"` + padding, noMatch, ""},
		{"a key of 256 bytes", "application/json", `{"document_key":"` + long + `"}`, match, ""},
		{"a key of 256 bytes among short ones", "application/json", `[{"document_key":"a"},{"document_key":"` + long + `"}]`, match, ""},
		{"escapes are measured decoded", "application/json", `{"document_key":"` + strings.Repeat(`k`, 255) + `"}`, noMatch, ""},
		{"a number is measured as written", "application/json", `{"document_key":` + strings.Repeat("9", 256) + `}`, match, ""},
		{"an object has no length", "application/json", `{"document_key":{"a":"` + long + `"}}`, noMatch, ""},
		{"the field left out", "application/json", `{"other":1}`, noMatch, ""},
	} {
		c.run(t, inJSON)
	}
	inForm := compiled(t, contract.BodyIndeterminateDeny, func(b *contract.CompiledBody) {
		b.Form = []contract.FormCondition{{Name: "key", Op: "longer_than", Value: "255"}}
	})
	bodyCase{"a form field of 255 bytes", form, "key=" + short, noMatch, ""}.run(t, inForm)
	bodyCase{"a form field of 256 bytes", form, "key=" + long, match, ""}.run(t, inForm)
	bodyCase{"a form field of 86 escaped characters that decode to 258 bytes", form, "key=" + strings.Repeat("%E2%82%AC", 86), match, ""}.run(t, inForm)
	inMultipart := compiled(t, contract.BodyIndeterminateDeny, func(b *contract.CompiledBody) {
		b.Multipart = []contract.MultipartCondition{{Name: "key", Op: "longer_than", Value: "0"}}
	})
	part := func(v string) string {
		return "--X\r\nContent-Disposition: form-data; name=\"key\"\r\n\r\n" + v + "\r\n--X--\r\n"
	}
	bodyCase{"an empty part", "multipart/form-data; boundary=X", part(""), noMatch, ""}.run(t, inMultipart)
	bodyCase{"a part of one byte", "multipart/form-data; boundary=X", part("k"), match, ""}.run(t, inMultipart)

	for _, bad := range []string{"", "-1", "1.5", "01", "ten", "1048577", "99999999"} {
		b := contract.CompiledBody{Representation: contract.RepresentationPayloadBytes, Matcher: contract.BodyMatcherVersion, Mode: contract.InspectModePreForward,
			MaxInspectBytes: 65536, OnIndeterminate: contract.BodyIndeterminateDeny, JSON: []contract.JSONCondition{{Path: "k", Op: "longer_than", Value: bad}}}
		if err := b.Validate(); err == nil {
			t.Errorf("a longer_than value of %q must be refused", bad)
		}
	}
}

// A path that reaches more values than are examined is not decided on the
// ones that were: a value beyond them may be the one that does not conform.
func TestJSONPathReachingMoreValuesThanAreExamined(t *testing.T) {
	list := func(n int, last string) string {
		var b bytes.Buffer
		b.WriteString(`{"items":[`)
		for i := 0; i < n-1; i++ {
			b.WriteString(`{"name":"ok"},`)
		}
		fmt.Fprintf(&b, `{"name":%q}]}`, last)
		return b.String()
	}
	allow := compiled(t, contract.BodyIndeterminateDeny, func(b *contract.CompiledBody) {
		b.JSON = []contract.JSONCondition{{Path: "items.name", Op: "not_regex", Value: `[a-z]+`}}
	})
	for _, c := range []bodyCase{
		{"64 conforming values", "application/json", list(64, "ok"), noMatch, ""},
		{"the 64th does not conform", "application/json", list(64, "x' OR 1=1"), match, ""},
		{"the 65th does not conform", "application/json", list(65, "x' OR 1=1"), undecide, contract.InspectJSONTooWide},
		{"65 conforming values", "application/json", list(65, "ok"), undecide, contract.InspectJSONTooWide},
		{"a value among the first 64 does not conform, of 200", "application/json", strings.Replace(list(200, "ok"), `"ok"`, `"NOT OK"`, 1), match, ""},
	} {
		c.run(t, allow)
	}
	deny := compiled(t, contract.BodyIndeterminateDeny, func(b *contract.CompiledBody) {
		b.JSON = []contract.JSONCondition{{Path: "items.name", Op: "contains", Value: "DROP"}}
	})
	bodyCase{"a denied word beyond the values examined", "application/json", list(65, "DROP TABLE"), undecide, contract.InspectJSONTooWide}.run(t, deny)
	bodyCase{"a denied word among the values examined", "application/json", list(64, "DROP TABLE"), match, ""}.run(t, deny)
	present := compiled(t, contract.BodyIndeterminateDeny, func(b *contract.CompiledBody) {
		b.JSON = []contract.JSONCondition{{Path: "items.name", Op: "present"}}
	})
	bodyCase{"presence is decided by the first value", "application/json", list(200, "ok"), match, ""}.run(t, present)
}
