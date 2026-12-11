// Package bodymatch evaluates compiled body clauses (representation
// payload_bytes.v1, matcher drost.sentry.body-matcher.v1) over the inspected
// prefix of a request body. The same code runs in the gateway before a
// request is forwarded and in the platform's impact preview, so a preview and
// the enforcing gateway cannot disagree about what matches.
//
// Matching is bounded: at most eight literals of 4-256 bytes found by
// substring search, and one RE2 expression (no backreferences or lookaround,
// linear time) whose compiled size times the inspected bytes is bounded at
// compile time. No code, no network or storage access.
//
// Semantics:
//   - The bytes are the request body after transfer decoding (chunked framing
//     removed) and before content decoding. A body with a Content-Encoding
//     other than identity is indeterminate (encoding_unsupported).
//   - Only the first max_inspect_bytes are examined, as one contiguous
//     sequence, so a literal split across network reads or segments matches.
//   - A literal is matched byte for byte, or with ASCII letters folded when
//     it is case-insensitive. Any literal found is a match.
//   - The pattern is evaluated over the inspected bytes as UTF-8 text.
//     Invalid UTF-8 makes it indeterminate (invalid_utf8); a multi-byte
//     character cut by the end of an incomplete prefix is not counted as
//     invalid. A pattern that asserts on the following byte ($, \z, \b, \B)
//     and matches only at the end of an incomplete prefix is indeterminate,
//     since the next byte is unknown.
//   - Without a match, a body that is not complete within the inspected
//     prefix is indeterminate (over_budget, body_incomplete,
//     inspection_resources_exhausted or not_inspected); never a no_match.
package bodymatch

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/drost-ai/sentry/internal/contract"
)

// Version is the matcher this package implements. It implements
// contract.BodyMatcherVersion with it.
const Version = contract.BodyMatcherVersionV2

// Matcher is one compiled body clause, ready to evaluate.
type Matcher struct {
	literals  [][]byte
	fold      []bool
	re        *regexp.Regexp
	multipart []multipartCond
	json      []jsonCond
	form      []formCond
	insts     int
	boundary  bool
	max       int64
}

// New validates a compiled body clause and prepares it.
func New(b *contract.CompiledBody) (*Matcher, error) {
	if b == nil {
		return nil, errors.New("no body clause")
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	m := &Matcher{max: b.MaxInspectBytes}
	for _, l := range b.Literals {
		raw, err := base64.StdEncoding.DecodeString(l.Base64)
		if err != nil {
			return nil, err
		}
		if l.CaseInsensitive {
			raw = asciiLower(raw)
		}
		m.literals = append(m.literals, raw)
		m.fold = append(m.fold, l.CaseInsensitive)
	}
	if b.Pattern != "" {
		expr := b.Pattern
		if b.PatternCaseInsensitive {
			expr = "(?i)" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			return nil, err
		}
		parsed, err := syntax.Parse(expr, syntax.Perl)
		if err != nil {
			return nil, err
		}
		prog, err := syntax.Compile(parsed.Simplify())
		if err != nil {
			return nil, err
		}
		m.re, m.insts, m.boundary = re, len(prog.Inst), assertsNext(parsed)
	}
	if mp, mpInsts, err := compileMultipartConds(b.Multipart); err != nil {
		return nil, err
	} else {
		m.multipart = mp
		m.insts += mpInsts
	}
	if js, jsInsts, err := compileJSONConds(b.JSON); err != nil {
		return nil, err
	} else {
		m.json = js
		m.insts += jsInsts
	}
	if fm, fmInsts, err := compileFormConds(b.Form); err != nil {
		return nil, err
	} else {
		m.form = fm
		m.insts += fmInsts
	}
	return m, nil
}

// MaxInspectBytes is the clause's inspection bound.
func (m *Matcher) MaxInspectBytes() int64 { return m.max }

// Cost bounds the work of evaluating n bytes, in instruction-bytes: the
// pattern's compiled size (plus one for the literal scans) times n.
func (m *Matcher) Cost(n int) int64 {
	return int64(min(int64(n), m.max)) * int64(m.insts+1)
}

// assertsNext reports whether an expression contains an empty-width
// assertion that depends on the byte after a position.
func assertsNext(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpEndText, syntax.OpEndLine, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	}
	for _, sub := range re.Sub {
		if assertsNext(sub) {
			return true
		}
	}
	return false
}

// Body is the inspected prefix of one request body.
type Body struct {
	// Prefix holds the first bytes of the body as received.
	Prefix []byte
	// Complete reports that Prefix is the whole body.
	Complete bool
	// Stop is why reading stopped when the body is not complete
	// (contract.InspectStop*).
	Stop string
	// ContentEncoding holds the request's Content-Encoding header values.
	ContentEncoding []string
	// ContentType holds the primary Content-Type header value (used when
	// ContentTypes is not populated).
	ContentType string
	// ContentTypes holds all Content-Type header values on the request so
	// structured matchers can detect duplicate Content-Type smuggling.
	ContentTypes []string

	lower []byte
}

// Identity reports whether the body's content coding is identity: no
// Content-Encoding, or only identity codings.
func (b *Body) Identity() bool {
	for _, v := range b.ContentEncoding {
		for _, c := range strings.Split(v, ",") {
			if c = strings.TrimSpace(c); c != "" && !strings.EqualFold(c, "identity") {
				return false
			}
		}
	}
	return true
}

func (b *Body) lowered() []byte {
	if b.lower == nil {
		b.lower = asciiLower(b.Prefix)
	}
	return b.lower
}

// Result is one clause's outcome.
type Result struct {
	Outcome string // contract.InspectMatch, InspectNoMatch or InspectIndeterminate
	Reason  string // set when indeterminate
}

func indeterminate(reason string) Result {
	return Result{Outcome: contract.InspectIndeterminate, Reason: reason}
}

// Match evaluates the clause over b.
func (m *Matcher) Match(b *Body) Result {
	if !b.Identity() {
		return indeterminate(contract.InspectEncodingUnsupported)
	}
	w, complete := b.Prefix, b.Complete
	if int64(len(w)) > m.max {
		w, complete = w[:m.max], false
	}
	for i, lit := range m.literals {
		hay := w
		if m.fold[i] {
			hay = b.lowered()[:len(w)]
		}
		if bytes.Contains(hay, lit) {
			return Result{Outcome: contract.InspectMatch}
		}
	}
	patternReason := ""
	if m.re != nil {
		text := w
		if !complete {
			text = trimPartialRune(w)
		}
		if !utf8.Valid(text) {
			patternReason = contract.InspectInvalidUTF8
		} else if loc := m.re.FindIndex(text); loc != nil {
			if complete || !m.boundary || loc[1] < len(text) {
				return Result{Outcome: contract.InspectMatch}
			}
			patternReason = incompleteReason(b, int64(len(b.Prefix)) > m.max)
		}
	}
	if patternReason != "" {
		return indeterminate(patternReason)
	}
	if len(m.multipart) > 0 {
		matched, mpReason := m.evalMultipart(b, w, complete)
		if matched {
			return Result{Outcome: contract.InspectMatch}
		}
		if mpReason != "" {
			return indeterminate(mpReason)
		}
	}
	if len(m.json) > 0 {
		matched, jsReason := m.evalJSON(b, w, complete)
		if matched {
			return Result{Outcome: contract.InspectMatch}
		}
		if jsReason != "" {
			return indeterminate(jsReason)
		}
	}
	if len(m.form) > 0 {
		matched, fmReason := m.evalForm(b, w, complete)
		if matched {
			return Result{Outcome: contract.InspectMatch}
		}
		if fmReason != "" {
			return indeterminate(fmReason)
		}
	}
	if complete {
		return Result{Outcome: contract.InspectNoMatch}
	}
	// Structured-only clauses that cleanly ruled out a non-matching Content-Type
	// (e.g. a JSON rule seeing a non-JSON multipart upload) do not need the rest
	// of an unrelated large upload body.
	if len(m.literals) == 0 && m.re == nil && (len(m.multipart) > 0 || len(m.json) > 0 || len(m.form) > 0) {
		return Result{Outcome: contract.InspectNoMatch}
	}
	return indeterminate(incompleteReason(b, int64(len(b.Prefix)) > m.max))
}

// incompleteReason explains why an incomplete body could not be decided.
func incompleteReason(b *Body, beyondClause bool) string {
	if beyondClause {
		return contract.InspectOverBudget
	}
	switch b.Stop {
	case contract.InspectStopDeadline, contract.InspectStopAborted:
		return contract.InspectBodyIncomplete
	case contract.InspectStopResources:
		return contract.InspectResourcesExhausted
	case contract.InspectStopNotRead:
		return contract.InspectNotInspected
	}
	return contract.InspectOverBudget
}

// trimPartialRune drops a UTF-8 sequence cut off at the end of b.
func trimPartialRune(b []byte) []byte {
	for i := 1; i <= utf8.UTFMax-1 && i <= len(b); i++ {
		c := b[len(b)-i]
		if c < utf8.RuneSelf {
			return b
		}
		if utf8.RuneStart(c) {
			if !utf8.FullRune(b[len(b)-i:]) {
				return b[:len(b)-i]
			}
			return b
		}
	}
	return b
}

func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// cache holds prepared matchers by compiled clause, so evaluating installed
// policies does not recompile their patterns. Entries live in memory only.
var cache = struct {
	sync.Mutex
	m map[[32]byte]*Matcher
}{m: map[[32]byte]*Matcher{}}

const maxCached = 512

// For returns the prepared matcher of a compiled clause.
func For(b *contract.CompiledBody) (*Matcher, error) {
	data, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	key := sha256.Sum256(data)
	cache.Lock()
	m := cache.m[key]
	cache.Unlock()
	if m != nil {
		return m, nil
	}
	if m, err = New(b); err != nil {
		return nil, err
	}
	cache.Lock()
	if len(cache.m) >= maxCached {
		clear(cache.m)
	}
	cache.m[key] = m
	cache.Unlock()
	return m, nil
}
