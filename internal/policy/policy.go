// Package policy evaluates compiled predicates
// (drost.sentry.metadata-predicate.v1 and request-predicate.v2) against a
// request. The same code runs in the gateway request path and in the
// platform's impact preview, so a preview and the enforcing gateway can never
// disagree about what matches.
//
// Metadata evaluation is bounded and linear: no regular expressions, no
// code, no network or storage access. A body clause is evaluated by package
// bodymatch over the inspected body prefix the caller supplies.
package policy

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"

	"github.com/drost-ai/sentry/internal/bodymatch"
	"github.com/drost-ai/sentry/internal/contract"
)

// Request is the canonical view of a request that predicates see.
type Request struct {
	Method  string
	Path    contract.PathResult
	Query   contract.QueryResult
	Headers http.Header
	Client  Client
	// Body is the inspected request body; nil when it was not inspected,
	// which makes a body clause indeterminate (not_inspected).
	Body *bodymatch.Body
}

// Client is the qualified client network source of a request, as resolved
// under a trust rule. An unresolved client never matches a source clause.
type Client struct {
	Resolved      bool
	Addr          netip.Addr
	TrustRule     string
	TrustRevision int
}

// ClientOf converts a recorded client identity.
func ClientOf(id contract.ClientIdentity) Client {
	c := Client{TrustRule: id.TrustRule, TrustRevision: id.TrustRevision}
	if c.TrustRevision == 0 {
		c.TrustRevision = 1 // v1 records: direct-edge-v1 revision 1
	}
	if a, err := netip.ParseAddr(id.IP); err == nil && id.Resolved() {
		c.Resolved, c.Addr = true, a.Unmap()
	}
	return c
}

// FromHTTP builds the canonical view from a parsed request.
func FromHTTP(method, requestURI string, headers http.Header) Request {
	rawPath, rawQuery, _ := contract.RequestTargetPath(requestURI)
	return Request{Method: method, Path: contract.CanonicalPath(rawPath), Query: contract.CanonicalQuery(rawQuery), Headers: headers}
}

// FromRecord builds the canonical view of a recorded transaction, including
// its client identity as resolved when it was recorded.
func FromRecord(h *contract.HTTPTransaction) Request {
	r := FromHTTP(h.Request.Method, h.Request.RequestURI, http.Header(h.Request.Headers))
	r.Client = ClientOf(h.ClientIdentity)
	return r
}

// Outcome of evaluating one compiled match.
type Outcome int

const (
	NoMatch Outcome = iota
	Match
	Indeterminate
)

// Detail is an evaluation together with the body clause's own result.
type Detail struct {
	Outcome Outcome
	// Body is the body clause's result; nil when the policy has no body
	// clause or its metadata clauses already ruled the request out.
	Body *bodymatch.Result
	// BodyPassed: the body was indeterminate and the clause's
	// on_indeterminate is pass, so the policy does not apply.
	BodyPassed bool
	// BodyStreamed: the body clause was decided on the body beyond its
	// inspected prefix (EvaluateWhole).
	BodyStreamed bool
}

// Evaluate returns the raw outcome; Matches turns Indeterminate into a
// decision using the policy's declared on_indeterminate.
func Evaluate(m *contract.CompiledMatch, r *Request) Outcome {
	return EvaluateDetail(m, r).Outcome
}

// EvaluateDetail evaluates the metadata clauses and then, unless they ruled
// the request out, the body clause. A body clause that is indeterminate
// makes the policy indeterminate, except that on_indeterminate pass makes it
// not apply.
func EvaluateDetail(m *contract.CompiledMatch, r *Request) Detail {
	out := MetadataOutcome(m, r)
	if out == NoMatch || m.Body == nil {
		return Detail{Outcome: out}
	}
	res := bodymatch.Result{Outcome: contract.InspectIndeterminate, Reason: contract.InspectNotInspected}
	if r.Body != nil {
		if bm, err := bodymatch.For(m.Body); err == nil {
			res = bm.Match(r.Body)
		}
	}
	d := Detail{Outcome: out, Body: &res}
	switch res.Outcome {
	case contract.InspectNoMatch:
		d.Outcome = NoMatch
	case contract.InspectIndeterminate:
		if m.Body.OnIndeterminate == contract.BodyIndeterminatePass {
			d.Outcome, d.BodyPassed = NoMatch, true
		} else {
			d.Outcome = Indeterminate
		}
	}
	return d
}

// EvaluateWhole evaluates a policy over a request whose whole body is known,
// as a gateway decides one that it forwards: on the inspected prefix (r.Body)
// and, where that leaves undecided a clause that can be decided on the parts
// of a longer body, on the rest of the body too. rest is the body after
// r.Body.Prefix.
func EvaluateWhole(m *contract.CompiledMatch, r *Request, rest []byte) Detail {
	d := EvaluateDetail(m, r)
	if d.Body == nil || r.Body == nil || d.Body.Outcome != contract.InspectIndeterminate || d.Body.Reason != contract.InspectOverBudget {
		return d
	}
	metadata := MetadataOutcome(m, r)
	bm, err := bodymatch.For(m.Body)
	if err != nil || metadata != Match {
		return d
	}
	st := bm.Stream(r.Body)
	if st == nil {
		return d
	}
	if _, decided := st.Result(); !decided {
		st.Write(rest)
		st.End()
	}
	res, _ := st.Result()
	d = Detail{Outcome: Match, Body: &res, BodyStreamed: true}
	switch res.Outcome {
	case contract.InspectNoMatch:
		d.Outcome = NoMatch
	case contract.InspectIndeterminate:
		if m.Body.OnIndeterminate == contract.BodyIndeterminatePass {
			d.Outcome, d.BodyPassed = NoMatch, true
		} else {
			d.Outcome = Indeterminate
		}
	}
	return d
}

// MetadataOutcome evaluates every clause except the body clause.
func MetadataOutcome(m *contract.CompiledMatch, r *Request) Outcome {
	indeterminate := false
	if len(m.Methods) > 0 {
		found := false
		for _, method := range m.Methods {
			if method == r.Method {
				found = true
				break
			}
		}
		if !found {
			return NoMatch
		}
	}
	if m.Path != nil {
		if !r.Path.Determinate {
			indeterminate = true
		} else if !m.Path.Matches(r.Path.Canonical) {
			return NoMatch
		}
	}
	for i := range m.Headers {
		if !headerMatches(&m.Headers[i], r.Headers) {
			return NoMatch
		}
	}
	if len(m.Query) > 0 {
		if !r.Query.Determinate {
			indeterminate = true
		} else {
			for i := range m.Query {
				if !queryMatches(&m.Query[i], r.Query.Params) {
					return NoMatch
				}
			}
		}
	}
	if m.Source != nil {
		switch sourceMatches(m.Source, r.Client) {
		case NoMatch:
			return NoMatch
		case Indeterminate:
			indeterminate = true
		}
	}
	if indeterminate {
		return Indeterminate
	}
	return Match
}

// sourceMatches evaluates a source clause. An unresolved client never
// matches: a known proxy is never blocked for a missing assertion, and an
// exemption never widens access on unresolved input. A client resolved
// under another trust rule or revision (recorded evidence after a trust
// change) is indeterminate; a gateway never installs a source clause bound
// to a trust rule other than its own.
func sourceMatches(s *contract.CompiledSource, c Client) Outcome {
	if !c.Resolved {
		return NoMatch
	}
	if c.TrustRule != s.TrustRule || c.TrustRevision != s.TrustRevision {
		return Indeterminate
	}
	for _, p := range s.Prefixes {
		if pfx, err := netip.ParsePrefix(p); err == nil && pfx.Contains(c.Addr) {
			return Match
		}
	}
	return NoMatch
}

// Matches applies on_indeterminate and reports whether the policy applies.
func Matches(m *contract.CompiledMatch, r *Request) (matched, indeterminate bool) {
	switch Evaluate(m, r) {
	case Match:
		return true, false
	case Indeterminate:
		return m.OnIndeterminate == "match", true
	}
	return false, false
}

func headerMatches(c *contract.CompiledCondition, h http.Header) bool {
	return evalFieldValues(c, h.Values(c.Name))
}

func queryMatches(c *contract.CompiledCondition, params []contract.QueryParam) bool {
	var values []string
	for _, p := range params {
		if p.Name == c.Name {
			values = append(values, p.Value)
		}
	}
	return evalFieldValues(c, values)
}

func evalFieldValues(c *contract.CompiledCondition, values []string) bool {
	switch c.Op {
	case "present":
		return len(values) > 0
	case "absent":
		return len(values) == 0
	case "not_equals_digest":
		if len(values) == 0 {
			return false
		}
		for _, v := range values {
			if !digestEquals(c, v) {
				return true
			}
		}
		return false
	case "longer_than":
		bound, err := contract.ParseLengthBound(c.Value)
		if err != nil {
			return false
		}
		for _, v := range values {
			if len(v) > bound {
				return true
			}
		}
		return false
	case "not_regex":
		if len(values) == 0 {
			return false
		}
		re, err := fullFieldRegexFor(c.Value, c.CaseInsensitive)
		if err != nil {
			return false
		}
		for _, v := range values {
			if !re.MatchString(v) {
				return true
			}
		}
		return false
	default:
		for _, v := range values {
			if conditionValueMatches(c, v) {
				return true
			}
		}
		return false
	}
}

func conditionValueMatches(c *contract.CompiledCondition, value string) bool {
	switch c.Op {
	case "equals_digest":
		return digestEquals(c, value)
	case "contains":
		if c.CaseInsensitive {
			return strings.Contains(asciiLowerStr(value), asciiLowerStr(c.Value))
		}
		return strings.Contains(value, c.Value)
	case "regex":
		re, err := fieldRegexFor(c.Value, c.CaseInsensitive)
		if err != nil {
			return false
		}
		return re.MatchString(value)
	default:
		return false
	}
}

func asciiLowerStr(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

var fieldRegexCache = struct {
	sync.Mutex
	m map[string]*regexp.Regexp
}{m: map[string]*regexp.Regexp{}}

func fullFieldRegexFor(pattern string, caseInsensitive bool) (*regexp.Regexp, error) {
	return fieldRegexFor(`\A(?:`+pattern+`)\z`, caseInsensitive)
}

func fieldRegexFor(pattern string, caseInsensitive bool) (*regexp.Regexp, error) {
	expr := pattern
	if caseInsensitive {
		expr = "(?i)" + pattern
	}
	fieldRegexCache.Lock()
	re := fieldRegexCache.m[expr]
	fieldRegexCache.Unlock()
	if re != nil {
		return re, nil
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	fieldRegexCache.Lock()
	if len(fieldRegexCache.m) >= 512 {
		clear(fieldRegexCache.m)
	}
	fieldRegexCache.m[expr] = re
	fieldRegexCache.Unlock()
	return re, nil
}

// Digest is the compiled form of an equality literal: SHA-256 over the
// decoded salt followed by the value.
func Digest(saltHex, value string) string {
	salt, _ := hex.DecodeString(saltHex)
	sum := sha256.Sum256(append(salt, value...))
	return hex.EncodeToString(sum[:])
}

func digestEquals(c *contract.CompiledCondition, value string) bool {
	return subtle.ConstantTimeCompare([]byte(Digest(c.Salt, value)), []byte(c.Digest)) == 1
}

// Protected is the platform-owned scope no agent deny policy applies to.
type Protected struct {
	Routes  []contract.PathMatch
	Methods []string
}

// Covers reports whether a request falls in the protected scope. An
// indeterminate path is not treated as protected: deny policies keep their
// fail-closed behavior for ambiguous input.
func (p Protected) Covers(r *Request) bool {
	for _, m := range p.Methods {
		if strings.EqualFold(m, r.Method) {
			return true
		}
	}
	if !r.Path.Determinate {
		return false
	}
	for _, route := range p.Routes {
		if contract.PathMatches(route.Op, route.Value, r.Path.Canonical) {
			return true
		}
	}
	return false
}

// CoversFolded is Covers without regard to the case of ASCII letters in the
// path. A deny policy whose path is compared that way is for an application
// that routes /Api and /api alike: what is protected there is protected in
// every case, and the policy denies none of it.
func (p Protected) CoversFolded(r *Request) bool {
	if p.Covers(r) {
		return true
	}
	if !r.Path.Determinate {
		return false
	}
	canonical := contract.ASCIILower(r.Path.Canonical)
	for _, route := range p.Routes {
		if contract.PathMatches(route.Op, contract.ASCIILower(route.Value), canonical) {
			return true
		}
	}
	return false
}

// CarvedOut reports whether the protected scope takes a request out of a
// deny policy's reach: what Covers says of it, and for a policy whose path is
// compared without regard to case, what CoversFolded says. The gateway that
// enforces a policy, the preview that says what it would touch and the
// verifier that probes it all ask this one question, so that none of them
// says of a request what another does not.
func (p Protected) CarvedOut(m *contract.CompiledMatch, r *Request) bool {
	if m != nil && m.Path != nil && m.Path.ASCIICaseInsensitive {
		return p.CoversFolded(r)
	}
	return p.Covers(r)
}

// SelectorOverlaps reports whether an exact/prefix path selector can match
// any path of another selector.
func SelectorOverlaps(a, b contract.PathMatch) bool {
	if a.ASCIICaseInsensitive || b.ASCIICaseInsensitive {
		// Where either is compared without regard to case, they overlap if they do so in any case.
		a.Value, b.Value = contract.ASCIILower(a.Value), contract.ASCIILower(b.Value)
	}
	switch {
	case a.Op == "exact" && b.Op == "exact":
		return a.Value == b.Value
	case a.Op == "exact":
		return contract.PathMatches(b.Op, b.Value, a.Value)
	case b.Op == "exact":
		return contract.PathMatches(a.Op, a.Value, b.Value)
	}
	return strings.HasPrefix(a.Value, b.Value) || strings.HasPrefix(b.Value, a.Value)
}
