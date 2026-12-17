package bodymatch

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/url"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/drost-ai/sentry/internal/contract"
)

const (
	maxMultipartParts = 64
	maxJSONDepth      = 32
	maxJSONPathFanout = 64
)

type compiledValueOp struct {
	op       string
	value    string
	valBytes []byte
	lowBytes []byte
	ci       bool
	re       *regexp.Regexp
	bound    int // longer_than: the length in bytes a value may not exceed
	insts    int
}

type formCond struct {
	name string
	compiledValueOp
}

type multipartCond struct {
	name  string
	field string
	compiledValueOp
}

type jsonCond struct {
	segments []string
	compiledValueOp
}

func compileValueOp(op, value string, ci bool) (compiledValueOp, error) {
	out := compiledValueOp{
		op:       op,
		value:    value,
		valBytes: []byte(value),
		ci:       ci,
	}
	if ci {
		out.lowBytes = asciiLower(out.valBytes)
	}
	if op == "longer_than" {
		bound, err := contract.ParseLengthBound(value)
		if err != nil {
			return out, err
		}
		out.bound = bound
	}
	if op == "regex" || op == "not_regex" {
		expr := value
		if op == "not_regex" {
			expr = `\A(?:` + value + `)\z`
		}
		if ci {
			expr = "(?i)" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return out, err
		}
		parsed, err := syntax.Parse(expr, syntax.Perl)
		if err != nil {
			return out, err
		}
		prog, err := syntax.Compile(parsed.Simplify())
		if err != nil {
			return out, err
		}
		out.re = re
		out.insts = len(prog.Inst)
	}
	return out, nil
}

func compileMultipartConds(conds []contract.MultipartCondition) ([]multipartCond, int, error) {
	if len(conds) == 0 {
		return nil, 0, nil
	}
	out := make([]multipartCond, 0, len(conds))
	totalInsts := 0
	for _, c := range conds {
		field := c.Field
		if field == "" {
			field = "value"
		}
		vop, err := compileValueOp(c.Op, c.Value, c.CaseInsensitive)
		if err != nil {
			return nil, 0, err
		}
		totalInsts += vop.insts + 1
		out = append(out, multipartCond{
			name:            c.Name,
			field:           field,
			compiledValueOp: vop,
		})
	}
	return out, totalInsts, nil
}

func compileFormConds(conds []contract.FormCondition) ([]formCond, int, error) {
	if len(conds) == 0 {
		return nil, 0, nil
	}
	out := make([]formCond, 0, len(conds))
	totalInsts := 0
	for _, c := range conds {
		vop, err := compileValueOp(c.Op, c.Value, c.CaseInsensitive)
		if err != nil {
			return nil, 0, err
		}
		totalInsts += vop.insts + 1
		out = append(out, formCond{name: c.Name, compiledValueOp: vop})
	}
	return out, totalInsts, nil
}

func compileJSONConds(conds []contract.JSONCondition) ([]jsonCond, int, error) {
	if len(conds) == 0 {
		return nil, 0, nil
	}
	out := make([]jsonCond, 0, len(conds))
	totalInsts := 0
	for _, c := range conds {
		segs, err := contract.SplitJSONPath(c.Path)
		if err != nil {
			return nil, 0, err
		}
		vop, err := compileValueOp(c.Op, c.Value, c.CaseInsensitive)
		if err != nil {
			return nil, 0, err
		}
		totalInsts += vop.insts + 1
		out = append(out, jsonCond{
			segments:        segs,
			compiledValueOp: vop,
		})
	}
	return out, totalInsts, nil
}

func mediaTypeOf(raw string) (string, map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil, nil
	}
	mt, params, err := mime.ParseMediaType(trimmed)
	if err != nil {
		return strings.ToLower(trimmed), nil, err
	}
	return strings.ToLower(mt), params, nil
}

type condOutcome int

const (
	condNoMatch condOutcome = iota
	condMatch
	condIndeterminate
)

func (c *compiledValueOp) equalBytes(v []byte) bool {
	if c.ci {
		return len(v) == len(c.lowBytes) && bytes.Equal(asciiLower(v), c.lowBytes)
	}
	return bytes.Equal(v, c.valBytes)
}

func (c *compiledValueOp) containsBytes(v []byte) bool {
	if c.ci {
		return bytes.Contains(asciiLower(v), c.lowBytes)
	}
	return bytes.Contains(v, c.valBytes)
}

func (c *compiledValueOp) evalPartBytes(values [][]byte, streamComplete bool, truncReason string) (condOutcome, string) {
	switch c.op {
	case "present":
		if len(values) > 0 {
			return condMatch, ""
		}
		if !streamComplete {
			return condIndeterminate, truncReason
		}
		return condNoMatch, ""
	case "absent":
		if len(values) > 0 {
			return condNoMatch, ""
		}
		if !streamComplete {
			return condIndeterminate, truncReason
		}
		return condMatch, ""
	case "equals":
		for _, v := range values {
			if c.equalBytes(v) {
				return condMatch, ""
			}
		}
		if !streamComplete {
			return condIndeterminate, truncReason
		}
		return condNoMatch, ""
	case "not_equals":
		for _, v := range values {
			if !c.equalBytes(v) {
				return condMatch, ""
			}
		}
		if !streamComplete {
			return condIndeterminate, truncReason
		}
		return condNoMatch, ""
	case "contains":
		for _, v := range values {
			if c.containsBytes(v) {
				return condMatch, ""
			}
		}
		if !streamComplete {
			return condIndeterminate, truncReason
		}
		return condNoMatch, ""
	case "regex":
		sawInvalidUTF8 := false
		for _, v := range values {
			if !utf8.Valid(v) {
				sawInvalidUTF8 = true
				continue
			}
			if c.re.Match(v) {
				return condMatch, ""
			}
		}
		if sawInvalidUTF8 {
			return condIndeterminate, contract.InspectPartInvalidUTF8
		}
		if !streamComplete {
			return condIndeterminate, truncReason
		}
		return condNoMatch, ""
	case "not_regex":
		for _, v := range values {
			// A printable-ASCII allowlist regex accepts only valid UTF-8 strings;
			// non-UTF-8 bytes in the targeted field determinately fail to conform.
			if !utf8.Valid(v) || !c.re.Match(v) {
				return condMatch, ""
			}
		}
		if !streamComplete {
			return condIndeterminate, truncReason
		}
		return condNoMatch, ""
	case "longer_than":
		for _, v := range values {
			if len(v) > c.bound {
				return condMatch, ""
			}
		}
		if !streamComplete {
			return condIndeterminate, truncReason
		}
		return condNoMatch, ""
	default:
		return condNoMatch, ""
	}
}

// evalForm decides the form conditions over an
// application/x-www-form-urlencoded body, decoded as a query string is
// (contract.CanonicalQuery's rules). A body with another media type is not a
// form and does not match. One with no Content-Type is read as a form:
// some frameworks read it so, and a field hidden that way must not pass.
func (m *Matcher) evalForm(b *Body, w []byte, complete bool) (bool, string) {
	rawCT, multiCT := b.effectiveContentType()
	if multiCT {
		return false, contract.InspectMalformedForm
	}
	_, params, err := mediaTypeOf(rawCT)
	if strings.TrimSpace(rawCT) != "" && err != nil {
		return false, contract.InspectMalformedForm
	}
	for k, v := range params {
		if strings.ToLower(k) != "charset" || !isUTF8Charset(v) {
			return false, contract.InspectMalformedForm
		}
	}
	text := w
	if !complete {
		// The last field may be cut off: only whole fields are judged.
		cut := bytes.LastIndexByte(text, '&')
		if cut < 0 {
			cut = 0
		}
		text = text[:cut]
	}
	if bytes.IndexByte(text, ';') >= 0 {
		return false, contract.InspectMalformedForm
	}
	values := make(map[string][][]byte, len(m.form))
	for i := range m.form {
		values[m.form[i].name] = nil
	}
	fields := 0
	for len(text) > 0 {
		var piece []byte
		if amp := bytes.IndexByte(text, '&'); amp >= 0 {
			piece, text = text[:amp], text[amp+1:]
		} else {
			piece, text = text, nil
		}
		if len(piece) == 0 {
			continue
		}
		if fields++; fields > contract.MaxFormParams {
			return false, contract.InspectMalformedForm
		}
		rawName, rawValue, _ := bytes.Cut(piece, []byte("="))
		name, err := url.QueryUnescape(string(rawName))
		if err != nil || strings.IndexByte(name, 0) >= 0 {
			return false, contract.InspectMalformedForm
		}
		value, err := url.QueryUnescape(string(rawValue))
		if err != nil {
			return false, contract.InspectMalformedForm
		}
		if held, wanted := values[name]; wanted {
			values[name] = append(held, []byte(value))
		}
	}
	truncReason := incompleteReason(b, int64(len(b.Prefix)) > m.max)
	firstIndet := ""
	for i := range m.form {
		c := &m.form[i]
		out, reason := c.evalPartBytes(values[c.name], complete, truncReason)
		switch out {
		case condNoMatch:
			return false, ""
		case condIndeterminate:
			if firstIndet == "" {
				firstIndet = reason
			}
		}
	}
	if firstIndet != "" {
		return false, firstIndet
	}
	return true, ""
}

// The encodings a body can be in, as far as conditions on fields go.
const (
	encNone      = iota // no body, and no word of what it would have been
	encMultipart        // multipart/*
	encJSON             // JSON by its content type, or by how it begins
	encForm             // application/x-www-form-urlencoded, or a body with no content type that is nothing else
	encOther            // something no group reads
	encUndecided        // it cannot be told
)

var (
	bomUTF8    = []byte{0xef, 0xbb, 0xbf}
	bomUTF16BE = []byte{0xfe, 0xff}
	bomUTF16LE = []byte{0xff, 0xfe}
)

// beginsAsJSON reports whether a body with no JSON content type begins as
// one that a parser would still read as JSON: with an object or an array, or
// with a byte-order mark or a NUL, behind which a parser that sniffs the
// character encoding finds its JSON. The second kind is never valid to the
// strict reader here, so it comes out as malformed and not as some other
// encoding in which the field would simply be absent.
func beginsAsJSON(w []byte) bool {
	if t := bytes.TrimLeft(w, " \t\r\n"); len(t) > 0 && (t[0] == '{' || t[0] == '[') {
		return true
	}
	if bytes.HasPrefix(w, bomUTF8) || bytes.HasPrefix(w, bomUTF16BE) || bytes.HasPrefix(w, bomUTF16LE) {
		return true
	}
	return bytes.IndexByte(w[:min(4, len(w))], 0) >= 0
}

// bodyEncoding is the encoding the body is in: by its content type, and
// where that names none of the three, by how the body begins. An application
// may read a body without looking at its content type, so a content type
// that says "text/plain" over a JSON object does not make it something else.
func bodyEncoding(b *Body, w []byte, complete bool) (enc int, reason string) {
	rawCT, several := b.effectiveContentType()
	if several {
		return encUndecided, contract.InspectUnexpectedContentType
	}
	mt, _, err := mediaTypeOf(rawCT)
	if strings.TrimSpace(rawCT) != "" && err != nil {
		// A content type that cannot be parsed (a parameter given twice, say) is read one way by
		// one framework and another way by the next. It is malformed for what it set out to be.
		bare, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(rawCT)), ";")
		switch bare = strings.TrimSpace(bare); {
		case strings.HasPrefix(bare, "multipart/"):
			return encUndecided, contract.InspectMalformedMultipart
		case bare == "application/x-www-form-urlencoded":
			return encUndecided, contract.InspectMalformedForm
		case bare == "application/json" || strings.HasSuffix(bare, "+json"):
			return encUndecided, contract.InspectMalformedJSON
		}
		return encUndecided, contract.InspectUnexpectedContentType
	}
	switch {
	case strings.HasPrefix(mt, "multipart/"):
		return encMultipart, ""
	case mt == "application/x-www-form-urlencoded":
		return encForm, ""
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		return encJSON, ""
	}
	switch {
	case len(w) == 0 && !complete:
		return encUndecided, incompleteReason(b, false)
	case len(w) == 0:
		return encNone, ""
	case beginsAsJSON(w):
		return encJSON, ""
	case mt != "":
		return encOther, ""
	case bytes.HasPrefix(bytes.TrimSpace(w), []byte("--")):
		return encMultipart, "" // parts with no boundary declared: the group that reads them says so
	}
	return encForm, ""
}

// evalFields decides the clause's conditions on fields. A body is in one
// encoding, and the group for that encoding reads it: the other groups say
// nothing about it, so a field cannot be present to one and absent to
// another. A body in an encoding the clause has no group for is undecided:
// the conditions were written to hold a field to something, and a body that
// carries the field some other way has not been held to it.
func (m *Matcher) evalFields(b *Body, w []byte, complete bool) (bool, string) {
	enc, reason := bodyEncoding(b, w, complete)
	switch {
	case enc == encUndecided:
		return false, reason
	case enc == encNone:
		return m.matchesNoFields(), ""
	case enc == encMultipart && len(m.multipart) > 0:
		return m.evalMultipart(b, w, complete)
	case enc == encJSON && len(m.json) > 0:
		return m.evalJSON(b, w, complete)
	case enc == encForm && len(m.form) > 0:
		return m.evalForm(b, w, complete)
	}
	return false, contract.InspectUnexpectedContentType
}

// matchesNoFields is the clause's outcome on a request with no body: there
// is no field in it in any encoding, so a group matches if all it asks is
// that fields be absent.
func (m *Matcher) matchesNoFields() bool {
	absent := func(n int, op func(int) string) bool {
		for i := 0; i < n; i++ {
			if op(i) != "absent" {
				return false
			}
		}
		return n > 0
	}
	return absent(len(m.multipart), func(i int) string { return m.multipart[i].op }) ||
		absent(len(m.json), func(i int) string { return m.json[i].op }) ||
		absent(len(m.form), func(i int) string { return m.form[i].op })
}

func (b *Body) effectiveContentType() (string, bool) {
	if len(b.ContentTypes) > 1 {
		return b.ContentTypes[0], true
	}
	if len(b.ContentTypes) == 1 {
		return b.ContentTypes[0], false
	}
	return b.ContentType, false
}

func isUTF8Charset(cs string) bool {
	switch strings.ToLower(strings.TrimSpace(cs)) {
	case "", "utf-8", "utf8", "us-ascii", "ascii":
		return true
	default:
		return false
	}
}

func isIdentityTransferEncoding(te string) bool {
	switch strings.ToLower(strings.TrimSpace(te)) {
	case "", "7bit", "8bit", "binary":
		return true
	default:
		return false
	}
}

// evalMultipart decides the multipart conditions over the inspected bytes w
// of a body (complete: w is the whole of it). See multipart_scan.go for how
// the body is read.
func (m *Matcher) evalMultipart(b *Body, w []byte, complete bool) (bool, string) {
	boundary, ok, reason := multipartBoundary(b, w)
	if !ok {
		return false, reason
	}
	st := m.newStream(boundary, len(w))
	st.sc.write(w, complete)
	return st.verdict(complete, incompleteReason(b, int64(len(b.Prefix)) > m.max))
}

type jsonKind int

const (
	jsonScalar jsonKind = iota
	jsonNull
	jsonObject
	jsonArray
)

type jsonVal struct {
	kind   jsonKind
	scalar string
	obj    map[string]jsonVal
	arr    []jsonVal
}

func (v jsonVal) isScalar() bool {
	return v.kind == jsonScalar
}

// loneSurrogateEscape reports whether a JSON text holds, in a string, a
// \uXXXX escape that is half of a UTF-16 surrogate pair with no other half:
// a high surrogate not followed at once by a low one, or a low one alone.
//
// RFC 8259 lets such a string through and says its meaning is unpredictable,
// and it is: this decoder puts U+FFFD in its place, so that a condition on
// the field judges a harmless character, while another parser hands the
// application the lone surrogate itself, which is not text and fails
// wherever it is next encoded. A field cannot be judged that two readers do
// not read alike (RFC 7493 forbids such strings for that reason).
func loneSurrogateEscape(w []byte) bool {
	hex4 := func(i int) (rune, bool) {
		if i+4 > len(w) {
			return 0, false
		}
		var r rune
		for _, c := range w[i : i+4] {
			switch {
			case c >= '0' && c <= '9':
				r = r<<4 | rune(c-'0')
			case c >= 'a' && c <= 'f':
				r = r<<4 | rune(c-'a'+10)
			case c >= 'A' && c <= 'F':
				r = r<<4 | rune(c-'A'+10)
			default:
				return 0, false
			}
		}
		return r, true
	}
	in := false
	for i := 0; i < len(w); i++ {
		switch c := w[i]; {
		case !in:
			in = c == '"'
		case c == '"':
			in = false
		case c == '\\' && i+1 < len(w):
			i++ // the escaped character: never read as the end of the string or the start of another escape
			if w[i] != 'u' {
				continue
			}
			r, ok := hex4(i + 1)
			if !ok {
				continue // not an escape this decoder accepts: it says so
			}
			i += 4
			switch {
			case r >= 0xDC00 && r <= 0xDFFF:
				return true // a low surrogate with no high one before it
			case r >= 0xD800 && r <= 0xDBFF:
				low, ok := rune(0), false
				if i+2 < len(w) && w[i+1] == '\\' && w[i+2] == 'u' {
					low, ok = hex4(i + 3)
				}
				if !ok || low < 0xDC00 || low > 0xDFFF {
					return true // a high surrogate with no low one after it
				}
				i += 6
			}
		}
	}
	return false
}

func parseJSONStrict(w []byte) (jsonVal, string) {
	if loneSurrogateEscape(w) {
		return jsonVal{}, contract.InspectMalformedJSON
	}
	dec := json.NewDecoder(bytes.NewReader(w))
	dec.UseNumber()
	root, reason := decodeJSONNode(dec, 0)
	if reason != "" {
		return jsonVal{}, reason
	}
	if _, err := dec.Token(); err != io.EOF {
		return jsonVal{}, contract.InspectMalformedJSON
	}
	return root, ""
}

func decodeJSONNode(dec *json.Decoder, depth int) (jsonVal, string) {
	if depth > maxJSONDepth {
		return jsonVal{}, contract.InspectJSONTooDeep
	}
	tok, err := dec.Token()
	if err != nil {
		return jsonVal{}, contract.InspectMalformedJSON
	}
	return decodeJSONToken(dec, tok, depth)
}

func decodeJSONToken(dec *json.Decoder, tok json.Token, depth int) (jsonVal, string) {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			if depth+1 > maxJSONDepth {
				return jsonVal{}, contract.InspectJSONTooDeep
			}
			obj := make(map[string]jsonVal)
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return jsonVal{}, contract.InspectMalformedJSON
				}
				key, ok := kt.(string)
				if !ok {
					return jsonVal{}, contract.InspectMalformedJSON
				}
				if _, dup := obj[key]; dup {
					return jsonVal{}, contract.InspectDuplicateJSONKey
				}
				val, reason := decodeJSONNode(dec, depth+1)
				if reason != "" {
					return jsonVal{}, reason
				}
				obj[key] = val
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim('}') {
				return jsonVal{}, contract.InspectMalformedJSON
			}
			return jsonVal{kind: jsonObject, obj: obj}, ""
		case '[':
			if depth+1 > maxJSONDepth {
				return jsonVal{}, contract.InspectJSONTooDeep
			}
			var arr []jsonVal
			for dec.More() {
				val, reason := decodeJSONNode(dec, depth+1)
				if reason != "" {
					return jsonVal{}, reason
				}
				arr = append(arr, val)
			}
			end, err := dec.Token()
			if err != nil || end != json.Delim(']') {
				return jsonVal{}, contract.InspectMalformedJSON
			}
			return jsonVal{kind: jsonArray, arr: arr}, ""
		default:
			return jsonVal{}, contract.InspectMalformedJSON
		}
	case string:
		return jsonVal{kind: jsonScalar, scalar: t}, ""
	case json.Number:
		return jsonVal{kind: jsonScalar, scalar: t.String()}, ""
	case bool:
		if t {
			return jsonVal{kind: jsonScalar, scalar: "true"}, ""
		}
		return jsonVal{kind: jsonScalar, scalar: "false"}, ""
	case nil:
		return jsonVal{kind: jsonNull}, ""
	default:
		return jsonVal{}, contract.InspectMalformedJSON
	}
}

// resolveJSONPath collects the values a path reaches, at most
// maxJSONPathFanout of them. It reports whether there were more: a condition
// over a truncated list may not conclude that no value matches, or that
// every value conforms.
func resolveJSONPath(cur jsonVal, segs []string, out []jsonVal) ([]jsonVal, bool) {
	if len(segs) == 0 {
		if len(out) >= maxJSONPathFanout {
			return out, true
		}
		return append(out, cur), false
	}
	head, rest := segs[0], segs[1:]
	switch cur.kind {
	case jsonObject:
		if next, ok := cur.obj[head]; ok {
			return resolveJSONPath(next, rest, out)
		}
	case jsonArray:
		if idx, err := strconv.Atoi(head); err == nil && idx >= 0 && idx < len(cur.arr) {
			return resolveJSONPath(cur.arr[idx], rest, out)
		}
		truncated := false
		for i := range cur.arr {
			var more bool
			if out, more = resolveJSONPath(cur.arr[i], segs, out); more {
				truncated = true
				break
			}
		}
		return out, truncated
	}
	return out, false
}

// evalJSONValues decides one condition over the values its path reached.
// truncated says the path reached more values than were collected: then a
// match found among them stands, and anything else is indeterminate.
func (c *compiledValueOp) evalJSONValues(vals []jsonVal, truncated bool) condOutcome {
	undecided := condNoMatch
	if truncated {
		undecided = condIndeterminate
	}
	switch c.op {
	case "present":
		if len(vals) > 0 {
			return condMatch
		}
		return condNoMatch
	case "absent":
		if len(vals) == 0 {
			return condMatch
		}
		return condNoMatch
	case "equals":
		for _, v := range vals {
			if v.isScalar() && c.equalBytes([]byte(v.scalar)) {
				return condMatch
			}
		}
		return undecided
	case "not_equals":
		for _, v := range vals {
			if !v.isScalar() || !c.equalBytes([]byte(v.scalar)) {
				return condMatch
			}
		}
		return undecided
	case "contains":
		for _, v := range vals {
			if v.isScalar() && c.containsBytes([]byte(v.scalar)) {
				return condMatch
			}
		}
		return undecided
	case "regex":
		for _, v := range vals {
			if v.isScalar() && c.re.MatchString(v.scalar) {
				return condMatch
			}
		}
		return undecided
	case "not_regex":
		for _, v := range vals {
			if !v.isScalar() || !c.re.MatchString(v.scalar) {
				return condMatch
			}
		}
		return undecided
	case "longer_than":
		// The length of a string, number or boolean as it is written once
		// decoded. An object, array or null has none: hold its type with not_regex.
		for _, v := range vals {
			if v.isScalar() && len(v.scalar) > c.bound {
				return condMatch
			}
		}
		return undecided
	default:
		return condNoMatch
	}
}

// evalJSON decides the JSON conditions over a body that evalFields has taken
// for JSON: by its content type, or by how it begins.
func (m *Matcher) evalJSON(b *Body, w []byte, complete bool) (bool, string) {
	if len(bytes.TrimSpace(w)) == 0 {
		return false, contract.InspectMalformedJSON // a body said to be JSON, with nothing in it
	}
	if !complete {
		return false, incompleteReason(b, int64(len(b.Prefix)) > m.max)
	}
	if !utf8.Valid(w) {
		return false, contract.InspectInvalidUTF8
	}
	root, reason := parseJSONStrict(w)
	if reason != "" {
		return false, reason
	}
	undecided := false
	for i := range m.json {
		c := &m.json[i]
		vals, truncated := resolveJSONPath(root, c.segments, nil)
		switch c.evalJSONValues(vals, truncated) {
		case condNoMatch:
			return false, ""
		case condIndeterminate:
			undecided = true
		}
	}
	if undecided {
		return false, contract.InspectJSONTooWide
	}
	return true, ""
}
