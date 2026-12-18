package bodymatch_test

import (
	"bytes"
	"fmt"
	"io"
	"math/rand"
	"mime/multipart"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/bodymatch"
	"github.com/drost-ai/sentry/internal/contract"
)

const (
	mpBoundary = "XbX"
	mpType     = "multipart/form-data; boundary=" + mpBoundary
	attack     = "x' OR 1=1--"
)

// noteAllowlist holds the part "note" to plain words.
func noteAllowlist(t *testing.T, onIndeterminate string) *bodymatch.Matcher {
	return compiled(t, onIndeterminate, func(b *contract.CompiledBody) {
		b.Multipart = []contract.MultipartCondition{{Name: "note", Op: "not_regex", Value: `[A-Za-z0-9 .,-]{0,80}`}}
	})
}

func filePart(content string) string {
	return "--" + mpBoundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n" + content
}

func notePart(value string) string {
	return "--" + mpBoundary + "\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n" + value
}

const mpClose = "--" + mpBoundary + "--\r\n"

// Frameworks do not agree on what delimits a part. A body that one of them
// would read with a field the others do not see is not decided by reading it
// one way: every occurrence of the boundary is a delimiter beyond doubt, or
// the body is malformed. Each "hidden" body here was put to a widely used
// form parser, which read the note the standard library's reader does not.
func TestABoundaryThatIsNotADelimiterBeyondDoubtLeavesTheBodyUndecided(t *testing.T) {
	m := noteAllowlist(t, contract.BodyIndeterminateDeny)
	malformed := contract.InspectMalformedMultipart
	for _, c := range []bodyCase{
		{"an ordinary upload with a conforming note", mpType, filePart("JUNK") + "\r\n" + notePart("Thanks, all good.") + "\r\n" + mpClose, noMatch, ""},
		{"an ordinary upload with the attack", mpType, filePart("JUNK") + "\r\n" + notePart(attack) + "\r\n" + mpClose, match, ""},
		{"no CRLF after the closing delimiter", mpType, notePart(attack) + "\r\n--" + mpBoundary + "--", match, ""},
		{"text before the first delimiter", mpType, "preamble\r\n" + notePart(attack) + "\r\n" + mpClose, match, ""},
		{"a folded header", mpType, "--" + mpBoundary + "\r\nContent-Disposition: form-data;\r\n name=\"note\"\r\n\r\n" + attack + "\r\n" + mpClose, match, ""},
		// The note is behind a delimiter that only some parsers take for one, or hidden inside the part before one that only some parsers split on.
		{"spaces after a delimiter", mpType, filePart("JUNK") + "\r\n--" + mpBoundary + "  \r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n" + attack + "\r\n" + mpClose, undecide, malformed},
		{"a tab after a delimiter", mpType, filePart("JUNK") + "\r\n--" + mpBoundary + "\t\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n" + attack + "\r\n" + mpClose, undecide, malformed},
		{"a payload smuggled past a space-padded delimiter into the preceding part", mpType,
			notePart("fine") + "\r\n--" + mpBoundary + " \r\nContent-Disposition: form-data; name=\"zzz\"\r\n\r\n" + attack + "\r\n" + mpClose, undecide, malformed},
		{"a note hidden behind a bare-LF delimiter", mpType,
			filePart("JUNK") + "\n--" + mpBoundary + "\nContent-Disposition: form-data; name=\"note\"\n\n" + attack + "\r\n" + mpClose, undecide, malformed},
		{"the same after a conforming note", mpType,
			notePart("fine") + "\r\n" + filePart("JUNK") + "\n--" + mpBoundary + "\nContent-Disposition: form-data; name=\"note\"\n\n" + attack + "\r\n" + mpClose, undecide, malformed},
		{"a delimiter after a bare CR", mpType, filePart("JUNK") + "\r--" + mpBoundary + "\r\n" + "Content-Disposition: form-data; name=\"note\"\r\n\r\n" + attack + "\r\n" + mpClose, undecide, malformed},
		{"the boundary in the middle of a line", mpType, filePart("JUNK --"+mpBoundary+" JUNK") + "\r\n" + mpClose, undecide, malformed},
		{"the boundary first in a part's content", mpType, "--" + mpBoundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\n--" + mpBoundary + "\r\n" +
			"Content-Disposition: form-data; name=\"note\"\r\n\r\n" + attack + "\r\n" + mpClose, undecide, malformed},
		{"a delimiter followed by neither CRLF nor dashes", mpType, filePart("JUNK") + "\r\n--" + mpBoundary + "x\r\n" + mpClose, undecide, malformed},
		{"a second form after the closing delimiter", mpType, notePart("fine") + "\r\n" + mpClose + notePart(attack) + "\r\n" + mpClose, undecide, malformed},
		{"text after the closing delimiter", mpType, notePart("fine") + "\r\n" + mpClose + "more", undecide, malformed},
		{"a bare LF in a part's headers", mpType, "--" + mpBoundary + "\r\nContent-Disposition: form-data; name=\"x\"\nContent-Disposition: form-data; name=\"note\"\r\n\r\n" + attack + "\r\n" + mpClose, undecide, malformed},
		{"headers ended by a bare LF pair", mpType, "--" + mpBoundary + "\r\nContent-Disposition: form-data; name=\"note\"\n\n" + attack + "\r\n" + mpClose, undecide, malformed},
		{"a body that ends inside a part", mpType, notePart("fine"), undecide, malformed},
		{"a body with no delimiter at all", mpType, "note=fine", undecide, malformed},
		{"a part with no headers", mpType, "--" + mpBoundary + "\r\n\r\n" + attack + "\r\n" + mpClose, undecide, malformed},
		{"a form with no parts", mpType, mpClose, noMatch, ""},
	} {
		c.run(t, m)
	}
	// The match that came before what is malformed stands: the request is denied either way,
	// and a clause that passes what it cannot decide still denies what it did decide.
	passing := noteAllowlist(t, contract.BodyIndeterminatePass)
	bodyCase{"the attack, then a stray boundary", mpType, notePart(attack) + "\r\n" + filePart("JUNK\n--"+mpBoundary+"\nx") + "\r\n" + mpClose, match, ""}.run(t, passing)
}

// upload is a multipart body with a file of n bytes and the notes given,
// before or after the file, and where each note's value begins.
func upload(n int, before, after []string) (body []byte, values []int) {
	var b bytes.Buffer
	note := func(v string) {
		b.WriteString(notePart(""))
		values = append(values, b.Len())
		b.WriteString(v + "\r\n")
	}
	for _, v := range before {
		note(v)
	}
	b.WriteString(filePart(""))
	junk := make([]byte, n)
	rng := rand.New(rand.NewSource(int64(n)))
	for i := range junk {
		junk[i] = byte(rng.Intn(256))
	}
	// Random bytes may hold the boundary by chance in no realistic run: three bytes after two dashes.
	junk = bytes.ReplaceAll(junk, []byte("--"+mpBoundary), []byte("__"+mpBoundary))
	b.Write(junk)
	b.WriteString("\r\n")
	for _, v := range after {
		note(v)
	}
	b.WriteString(mpClose)
	return b.Bytes(), values
}

// streamed puts a body to the matcher as the gateway would: the first limit
// bytes as the inspected prefix, the rest in pieces. It returns the outcome
// and the largest safe offset seen while the clause was undecided or matched.
func streamed(t *testing.T, m *bodymatch.Matcher, body []byte, limit, piece int) (bodymatch.Result, int64) {
	t.Helper()
	prefix := &bodymatch.Body{Prefix: body[:limit], Stop: contract.InspectStopLimit, ContentType: mpType}
	if res := m.Match(prefix); res.Outcome != undecide {
		return res, 0
	}
	st := m.Stream(prefix)
	if st == nil {
		t.Fatal("the clause cannot be decided as the body arrives")
	}
	safe := st.Safe()
	for at := limit; at < len(body); at += piece {
		if _, decided := st.Result(); decided {
			break
		}
		st.Write(body[at:min(at+piece, len(body))])
		if res, decided := st.Result(); !decided || res.Outcome != noMatch {
			safe = max(safe, st.Safe())
		}
	}
	if _, decided := st.Result(); !decided {
		st.End()
	}
	res, decided := st.Result()
	if !decided {
		t.Fatal("the body has ended and the clause is not decided")
	}
	if res.Outcome == noMatch && st.Safe() != int64(len(body)) {
		t.Fatalf("a body that does not match is safe to its end: %d of %d", st.Safe(), len(body))
	}
	return res, safe
}

// A condition on a small part of an upload is decided whatever the upload's
// size: by the end of the part that settles it, and before a byte of that
// part is safe to forward.
func TestANamedPartOfALargeUploadIsDecidedAsItArrives(t *testing.T) {
	m := noteAllowlist(t, contract.BodyIndeterminateDeny)
	const limit, size = 65536, 300 << 10
	for _, piece := range []int{1 << 15, 4096, 977, 61} {
		t.Run(fmt.Sprintf("pieces of %d", piece), func(t *testing.T) {
			// The legitimate upload that the inspection limit used to deny.
			body, _ := upload(size, nil, []string{"Thanks, all good."})
			if res, _ := streamed(t, m, body, limit, piece); res.Outcome != noMatch {
				t.Fatalf("a large upload with a conforming note: %+v", res)
			}
			// The attack behind a file larger than the limit, which used to pass a clause that let the undecided through.
			body, values := upload(size, nil, []string{attack})
			res, safe := streamed(t, m, body, limit, piece)
			if res.Outcome != match || safe > int64(values[0]) {
				t.Fatalf("the attack behind the file: %+v, and %d bytes were safe where its value begins at %d", res, safe, values[0])
			}
			// A conforming note first, the attack in a second one after the file: every occurrence is judged.
			body, values = upload(size, []string{"fine"}, []string{"fine too", attack})
			res, safe = streamed(t, m, body, limit, piece)
			if res.Outcome != match || safe > int64(values[2]) || safe < int64(values[1]) {
				t.Fatalf("the attack in a later note: %+v, safe %d, the notes' values begin at %v", res, safe, values)
			}
			// A note hidden behind a bare-LF delimiter far beyond the inspected prefix.
			body, _ = upload(size, nil, nil)
			hidden := append(bytes.TrimSuffix(body, []byte("\r\n"+mpClose)), []byte("\n--"+mpBoundary+"\nContent-Disposition: form-data; name=\"note\"\n\n"+attack+"\r\n"+mpClose)...)
			if res, _ := streamed(t, m, hidden, limit, piece); res.Outcome != undecide || res.Reason != contract.InspectMalformedMultipart {
				t.Fatalf("a hidden note beyond the prefix: %+v", res)
			}
			// A space-padded delimiter after a conforming note far beyond the prefix: python-multipart keeps what follows inside note.
			body, _ = upload(size, nil, []string{"fine"})
			padded := append(bytes.TrimSuffix(body, []byte("\r\n"+mpClose)), []byte("\r\n--"+mpBoundary+" \r\nContent-Disposition: form-data; name=\"zzz\"\r\n\r\n"+attack+"\r\n"+mpClose)...)
			if res, _ := streamed(t, m, padded, limit, piece); res.Outcome != undecide || res.Reason != contract.InspectMalformedMultipart {
				t.Fatalf("a space-padded delimiter beyond the prefix: %+v", res)
			}
			// A body cut off before its closing delimiter never completes the request.
			body, _ = upload(size, nil, []string{"fine"})
			if res, _ := streamed(t, m, body[:len(body)-len(mpClose)], limit, piece); res.Outcome != undecide || res.Reason != contract.InspectMalformedMultipart {
				t.Fatalf("a body without its closing delimiter: %+v", res)
			}
		})
	}
}

func TestWhatAStreamHoldsBackAndWhatItCannotDecide(t *testing.T) {
	const limit, size = 65536, 200 << 10
	// A part that must be absent is known to be only at the end: the closing delimiter is held until then.
	absent := compiled(t, contract.BodyIndeterminateDeny, func(b *contract.CompiledBody) {
		b.Multipart = []contract.MultipartCondition{{Name: "token", Op: "absent"}, {Name: "note", Op: "present"}}
	})
	body, _ := upload(size, nil, []string{"fine"})
	res, safe := streamed(t, absent, body, limit, 4096)
	if res.Outcome != match || safe > int64(len(body)-len(mpClose)-2) {
		t.Fatalf("a note and no token: %+v, safe %d of %d", res, safe, len(body))
	}
	withToken := bytes.Replace(body, []byte(mpClose), []byte("--"+mpBoundary+"\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\nt\r\n"+mpClose), 1)
	if res, _ := streamed(t, absent, withToken, limit, 4096); res.Outcome != noMatch {
		t.Fatalf("a note and a token: %+v", res)
	}

	// A named part too long to hold is not decided by its beginning, except in its length.
	m := noteAllowlist(t, contract.BodyIndeterminateDeny)
	long, values := upload(size, nil, []string{strings.Repeat("a", 70<<10)})
	res, safe = streamed(t, m, long, limit, 4096)
	if res.Outcome != undecide || res.Reason != contract.InspectOverBudget || safe > int64(values[0]) {
		t.Fatalf("a note longer than is held: %+v, safe %d, value at %d", res, safe, values[0])
	}
	bounded := compiled(t, contract.BodyIndeterminatePass, func(b *contract.CompiledBody) {
		b.Multipart = []contract.MultipartCondition{{Name: "note", Op: "longer_than", Value: "2000"}}
	})
	if res, _ := streamed(t, bounded, long, limit, 4096); res.Outcome != match {
		t.Fatalf("a note longer than its bound: %+v", res)
	}

	// A condition on a file's name is decided by the part's headers, before any of its content.
	named := compiled(t, contract.BodyIndeterminateDeny, func(b *contract.CompiledBody) {
		b.Multipart = []contract.MultipartCondition{{Name: "file", Field: "filename", Op: "regex", Value: `\.svg$`, CaseInsensitive: true}}
	})
	svg := []byte(notePart(strings.Repeat("words ", 12000)) + "\r\n--" + mpBoundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x.SVG\"\r\n\r\n<svg/>\r\n" + mpClose)
	res, safe = streamed(t, named, svg, limit, 4096)
	if res.Outcome != match || safe > int64(bytes.Index(svg, []byte(`name="file"`))) {
		t.Fatalf("a file name: %+v, safe %d", res, safe)
	}

	// What searches the body's bytes cannot be decided part by part, and a body that is whole needs no stream.
	prefix := &bodymatch.Body{Prefix: body[:limit], Stop: contract.InspectStopLimit, ContentType: mpType}
	literal := compiled(t, contract.BodyIndeterminateDeny, func(b *contract.CompiledBody) {
		b.Literals = []contract.CompiledLiteral{{Base64: "dW5pb24gc2VsZWN0"}}
		b.Multipart = []contract.MultipartCondition{{Name: "note", Op: "present"}}
	})
	if literal.Stream(prefix) != nil {
		t.Fatal("a clause with a literal was given a stream")
	}
	for name, other := range map[string]*bodymatch.Body{
		"a whole body":         {Prefix: body, Complete: true, ContentType: mpType},
		"a body of JSON":       {Prefix: body[:limit], Stop: contract.InspectStopLimit, ContentType: "application/json"},
		"a client that stalls": {Prefix: body[:limit], Stop: contract.InspectStopDeadline, ContentType: mpType},
		"an encoded body":      {Prefix: body[:limit], Stop: contract.InspectStopLimit, ContentType: mpType, ContentEncoding: []string{"gzip"}},
	} {
		if m.Stream(other) != nil {
			t.Fatalf("%s was given a stream", name)
		}
	}
}

// On a body every parser reads the same way, the scanner reads what the
// standard library reads: the same parts, with the same content.
func TestTheScannerAgreesWithTheStandardReaderOnWellFormedBodies(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	alphabet := []byte("ab -\r\n\"'=;:%\x00\xff")
	for round := 0; round < 300; round++ {
		var b bytes.Buffer
		w := multipart.NewWriter(&b)
		if err := w.SetBoundary(mpBoundary); err != nil {
			t.Fatal(err)
		}
		want := []string{}
		for p, parts := 0, rng.Intn(6); p < parts; p++ {
			value := make([]byte, rng.Intn(40))
			for i := range value {
				value[i] = alphabet[rng.Intn(len(alphabet))]
			}
			name := "other"
			if rng.Intn(2) == 0 {
				name = "note"
				want = append(want, string(value))
			}
			part, err := w.CreateFormField(name)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = part.Write(value)
		}
		_ = w.Close()
		body := b.Bytes()

		// What the standard reader finds in "note".
		var std []string
		for mr := multipart.NewReader(bytes.NewReader(body), mpBoundary); ; {
			part, err := mr.NextRawPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("round %d: the standard reader refused its own writer's body: %v", round, err)
			}
			value, _ := io.ReadAll(part)
			if part.FormName() == "note" {
				std = append(std, string(value))
			}
		}
		if fmt.Sprint(std) != fmt.Sprint(want) {
			t.Fatalf("round %d: the test's own bookkeeping is off", round)
		}
		// The scanner is asked the same through conditions: is there a note, and is one of them exactly this value.
		present := compiled(t, contract.BodyIndeterminateDeny, func(c *contract.CompiledBody) {
			c.Multipart = []contract.MultipartCondition{{Name: "note", Op: "present"}}
		})
		res := present.Match(&bodymatch.Body{Prefix: body, Complete: true, ContentType: mpType})
		if (res.Outcome == match) != (len(want) > 0) || res.Outcome == undecide {
			t.Fatalf("round %d: %d note(s), and the scanner says %+v of %q", round, len(want), res, body)
		}
		for _, value := range want {
			if strings.ContainsAny(value, "\x00\xff") || len(value) == 0 || len(value) > 256 {
				continue // a condition's value is printable text
			}
			printable := true
			for _, c := range []byte(value) {
				printable = printable && c >= 0x20 && c < 0x7f
			}
			if !printable {
				continue
			}
			equals := compiled(t, contract.BodyIndeterminateDeny, func(c *contract.CompiledBody) {
				c.Multipart = []contract.MultipartCondition{{Name: "note", Op: "equals", Value: value}}
			})
			if res := equals.Match(&bodymatch.Body{Prefix: body, Complete: true, ContentType: mpType}); res.Outcome != match {
				t.Fatalf("round %d: the note %q was not read as written: %+v", round, value, res)
			}
		}
	}
}
