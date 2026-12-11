package bodymatch

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"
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

type parsedPart struct {
	name        string
	filename    string
	contentType string
	value       []byte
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
	mt, params, err := mediaTypeOf(rawCT)
	if strings.TrimSpace(rawCT) != "" && err != nil {
		return false, contract.InspectMalformedForm
	}
	if mt != "" && mt != "application/x-www-form-urlencoded" {
		return false, ""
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

func parseFormDataDisposition(hdr textproto.MIMEHeader) (name string, filename string, ok bool) {
	cds := hdr[textproto.CanonicalMIMEHeaderKey("Content-Disposition")]
	if len(cds) != 1 {
		return "", "", false
	}
	rawCD := strings.TrimSpace(cds[0])
	if rawCD == "" || strings.Contains(strings.ToLower(rawCD), "name*=") || strings.Contains(strings.ToLower(rawCD), "filename*=") {
		return "", "", false
	}
	disp, params, err := mime.ParseMediaType(rawCD)
	if err != nil || strings.ToLower(disp) != "form-data" || params == nil {
		return "", "", false
	}
	name = params["name"]
	if name == "" {
		return "", "", false
	}
	return name, params["filename"], true
}

func (m *Matcher) evalMultipart(b *Body, w []byte, complete bool) (bool, string) {
	rawCT, multiCT := b.effectiveContentType()
	if multiCT {
		return false, contract.InspectMalformedMultipart
	}
	mt, params, err := mediaTypeOf(rawCT)
	if strings.TrimSpace(rawCT) != "" && err != nil {
		return false, contract.InspectMalformedMultipart
	}
	isMultipart := strings.HasPrefix(mt, "multipart/")
	if !isMultipart {
		if mt == "" && bytes.HasPrefix(bytes.TrimSpace(w), []byte("--")) {
			return false, contract.InspectMalformedMultipart
		}
		return false, ""
	}
	if params == nil || strings.TrimSpace(params["boundary"]) == "" {
		return false, contract.InspectMalformedMultipart
	}
	for k, v := range params {
		switch strings.ToLower(k) {
		case "boundary":
		case "charset":
			if !isUTF8Charset(v) {
				return false, contract.InspectMalformedMultipart
			}
		default:
			return false, contract.InspectMalformedMultipart
		}
	}
	boundary := params["boundary"]
	mr := multipart.NewReader(bytes.NewReader(w), boundary)
	var parts []parsedPart
	streamComplete := false
	truncReason := incompleteReason(b, int64(len(b.Prefix)) > m.max)

	for {
		part, nextErr := mr.NextRawPart()
		if nextErr == io.EOF {
			streamComplete = complete
			break
		}
		if nextErr != nil {
			if !complete {
				streamComplete = false
				break
			}
			return false, contract.InspectMalformedMultipart
		}
		if len(parts) >= maxMultipartParts {
			_ = part.Close()
			return false, contract.InspectOverBudget
		}
		formName, fileName, dispOK := parseFormDataDisposition(part.Header)
		if !dispOK {
			_ = part.Close()
			return false, contract.InspectMalformedMultipart
		}
		cts := part.Header[textproto.CanonicalMIMEHeaderKey("Content-Type")]
		if len(cts) > 1 {
			_ = part.Close()
			return false, contract.InspectMalformedMultipart
		}
		partCT := ""
		if len(cts) == 1 && strings.TrimSpace(cts[0]) != "" {
			partCT = cts[0]
			_, partParams, ctErr := mediaTypeOf(partCT)
			if ctErr != nil || (partParams != nil && !isUTF8Charset(partParams["charset"])) {
				_ = part.Close()
				return false, contract.InspectMalformedMultipart
			}
		}
		ctes := part.Header[textproto.CanonicalMIMEHeaderKey("Content-Transfer-Encoding")]
		if len(ctes) > 1 || (len(ctes) == 1 && !isIdentityTransferEncoding(ctes[0])) {
			_ = part.Close()
			return false, contract.InspectMalformedMultipart
		}
		val, readErr := io.ReadAll(io.LimitReader(part, int64(len(w))+1))
		_ = part.Close()
		if readErr != nil {
			if !complete {
				streamComplete = false
				break
			}
			return false, contract.InspectMalformedMultipart
		}
		if formName == "_charset_" && !isUTF8Charset(string(val)) {
			return false, contract.InspectMalformedMultipart
		}
		parts = append(parts, parsedPart{
			name:        formName,
			filename:    fileName,
			contentType: partCT,
			value:       val,
		})
	}

	firstIndet := ""
	for i := range m.multipart {
		c := &m.multipart[i]
		var values [][]byte
		for _, p := range parts {
			if p.name != c.name {
				continue
			}
			switch c.field {
			case "filename":
				values = append(values, []byte(p.filename))
			case "content_type":
				values = append(values, []byte(p.contentType))
			default:
				values = append(values, p.value)
			}
		}
		out, reason := c.evalPartBytes(values, streamComplete, truncReason)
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

func parseJSONStrict(w []byte) (jsonVal, string) {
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

func (m *Matcher) evalJSON(b *Body, w []byte, complete bool) (bool, string) {
	rawCT, multiCT := b.effectiveContentType()
	if multiCT {
		return false, contract.InspectMalformedJSON
	}
	mt, _, ctErr := mediaTypeOf(rawCT)
	if strings.TrimSpace(rawCT) != "" && ctErr != nil {
		return false, contract.InspectMalformedJSON
	}
	trimmed := bytes.TrimSpace(w)
	isJSONCT := mt == "application/json" || strings.HasSuffix(mt, "+json")
	looksJSON := len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')

	if !isJSONCT && !looksJSON {
		if strings.HasPrefix(mt, "multipart/") || mt == "application/x-www-form-urlencoded" || len(trimmed) == 0 {
			return false, ""
		}
		if len(m.multipart) > 0 || len(m.form) > 0 {
			return false, ""
		}
	}
	if len(trimmed) == 0 {
		if isJSONCT {
			return false, contract.InspectMalformedJSON
		}
		return false, ""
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
