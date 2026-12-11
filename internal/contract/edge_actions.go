package contract

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"sort"
	"strconv"
	"time"
)

// Request-predicate v2 clauses, their compiled forms, executor rollout and
// gateway membership (docs/e02-edge-contract.md sections 4 and 5).

// Source clause bounds.
const (
	MaxSourceCIDRs     = 8
	MinSourcePrefixLen = 16
)

// SourceClause matches qualified client network sources: IPv4 addresses or
// prefixes (/16 to /32). It matches only a resolved client identity; an
// unresolved request never matches it.
type SourceClause struct {
	CIDRs []string `json:"cidrs" schema:"minItems=1;maxItems=8;itemMaxLength=18"`
}

// Validate checks every prefix is canonical IPv4 within the bounds.
func (c *SourceClause) Validate() error {
	if len(c.CIDRs) == 0 || len(c.CIDRs) > MaxSourceCIDRs {
		return fmt.Errorf("source clause needs 1 to %d prefixes", MaxSourceCIDRs)
	}
	seen := map[string]bool{}
	for _, s := range c.CIDRs {
		p, err := ParseSourcePrefix(s)
		if err != nil {
			return err
		}
		if p.String() != s {
			return fmt.Errorf("source prefix %q is not canonical (want %s)", s, p)
		}
		if seen[s] {
			return fmt.Errorf("source prefix %q is duplicated", s)
		}
		seen[s] = true
	}
	return nil
}

// ParseSourcePrefix parses an IPv4 address or prefix for a source clause.
func ParseSourcePrefix(s string) (netip.Prefix, error) {
	var p netip.Prefix
	if addr, err := netip.ParseAddr(s); err == nil {
		p = netip.PrefixFrom(addr, addr.BitLen())
	} else if p, err = netip.ParsePrefix(s); err != nil {
		return p, fmt.Errorf("source %q is not an IPv4 address or prefix", s)
	}
	if !p.Addr().Is4() {
		return p, fmt.Errorf("source %q: only IPv4 sources are qualified", s)
	}
	if p.Bits() < MinSourcePrefixLen {
		return p, fmt.Errorf("source %q is broader than /%d", s, MinSourcePrefixLen)
	}
	return p.Masked(), nil
}

// Body clause bounds.
const (
	MaxBodyLiterals       = 8
	MaxBodyMultipartConds = 8
	MaxBodyJSONConds      = 8
	MaxBodyFormConds      = 8
	MaxFormParams         = 256
	MaxJSONPathSegments   = 8
	MinBodyLiteralBytes   = 4
	MaxBodyLiteralBytes   = 256
	MaxBodyPatternBytes   = 256
	MaxBodyPatternInsts   = 2000
	MaxBodyPatternRepeat  = 100
	// MaxBodyPatternCost bounds compiled instructions times inspected
	// bytes: RE2 runs in time linear in both (about 5 ns per
	// instruction-byte measured on the development host), so this keeps
	// one pattern's worst case near 90 ms there.
	MaxBodyPatternCost      = 1 << 24
	DefaultMaxInspectBytes  = 64 << 10
	CeilingMaxInspectBytes  = 1 << 20
	BodyIndeterminateDeny   = "deny"
	BodyIndeterminatePass   = "pass"
	BodyFragmentHandleKind  = "body_fragment"
	BodyFormValueHandleKind = "body_form_value"
)

// BodyLiteral is one byte string to find in the inspected body: printable
// text, base64 bytes, or the opaque handle of a body fragment from request
// features (resolved by the platform at compile time).
type BodyLiteral struct {
	Text            string `json:"text,omitempty" schema:"maxLength=256"`
	Base64          string `json:"base64,omitempty" schema:"maxLength=344"`
	Handle          string `json:"fragment_handle,omitempty" schema:"pattern=^mh_[a-z2-7]{26}$"`
	CaseInsensitive bool   `json:"ascii_case_insensitive,omitempty"`
}

// Bytes returns the literal's bytes when it is given inline.
func (l BodyLiteral) Bytes() ([]byte, error) {
	switch {
	case l.Text != "":
		return []byte(l.Text), nil
	case l.Base64 != "":
		b, err := base64.StdEncoding.DecodeString(l.Base64)
		if err != nil {
			return nil, errors.New("body literal base64 is invalid")
		}
		return b, nil
	}
	return nil, nil
}

// MaxFieldLengthBound is the largest bound a longer_than condition may name.
const MaxFieldLengthBound = 1 << 20

var lengthBoundRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,6})$`)

// ParseLengthBound reads the value of a longer_than condition: a decimal
// number of bytes from 0 to MaxFieldLengthBound.
func ParseLengthBound(value string) (int, error) {
	if !lengthBoundRE.MatchString(value) {
		return 0, errors.New("a longer_than value is a decimal number of bytes")
	}
	n, err := strconv.Atoi(value)
	if err != nil || n > MaxFieldLengthBound {
		return 0, fmt.Errorf("a longer_than value is at most %d", MaxFieldLengthBound)
	}
	return n, nil
}

// MultipartCondition matches a named part inside a multipart/form-data body.
// Field selects what part datum is tested: "value" (default when empty),
// "filename", or "content_type". Binary bytes in other multipart parts (such
// as an uploaded PNG file) do not make text part evaluation indeterminate.
type MultipartCondition struct {
	Name            string `json:"name" schema:"minLength=1;maxLength=128"`
	Field           string `json:"field,omitempty" schema:"enum=value|filename|content_type"`
	Op              string `json:"op" schema:"enum=present|absent|equals|not_equals|contains|regex|not_regex|longer_than"`
	Value           string `json:"value,omitempty" schema:"maxLength=256"`
	CaseInsensitive bool   `json:"ascii_case_insensitive,omitempty"`
}

// FormCondition matches a named field of an application/x-www-form-urlencoded
// body, decoded the way a query string is: fields split on '&' only, each
// name and value percent-decoded once, repeated names kept. A body that
// cannot be decoded with certainty (a ';', an invalid escape, a NUL in a
// name, more than MaxFormParams fields, a charset other than UTF-8) is
// indeterminate (malformed_form). A body sent with no Content-Type is read
// as a form too, as some frameworks read it.
type FormCondition struct {
	Name            string `json:"name" schema:"minLength=1;maxLength=128"`
	Op              string `json:"op" schema:"enum=present|absent|equals|not_equals|contains|regex|not_regex|longer_than"`
	Value           string `json:"value,omitempty" schema:"maxLength=256"`
	CaseInsensitive bool   `json:"ascii_case_insensitive,omitempty"`
}

// JSONCondition matches a dot-separated field path (escape literal dots in key
// names as \.) inside an application/json body. Duplicate object keys anywhere
// in the payload make JSON evaluation indeterminate (duplicate_json_key).
type JSONCondition struct {
	Path            string `json:"path" schema:"minLength=1;maxLength=128"`
	Op              string `json:"op" schema:"enum=present|absent|equals|not_equals|contains|regex|not_regex|longer_than"`
	Value           string `json:"value,omitempty" schema:"maxLength=256"`
	CaseInsensitive bool   `json:"ascii_case_insensitive,omitempty"`
}

// SplitJSONPath splits a dot-separated JSON path (with \. escaped literal
// dots) into 1..MaxJSONPathSegments non-empty segments.
func SplitJSONPath(raw string) ([]string, error) {
	if raw == "" || len(raw) > 128 || !printableASCII.MatchString(raw) {
		return nil, errors.New("json path must be 1 to 128 printable ASCII bytes")
	}
	var segs []string
	var cur []byte
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' {
			if i+1 >= len(raw) || (raw[i+1] != '.' && raw[i+1] != '\\') {
				return nil, fmt.Errorf("json path %q has invalid escape", raw)
			}
			cur = append(cur, raw[i+1])
			i++
			continue
		}
		if raw[i] == '.' {
			if len(cur) == 0 {
				return nil, fmt.Errorf("json path %q contains an empty segment", raw)
			}
			segs = append(segs, string(cur))
			cur = cur[:0]
			continue
		}
		cur = append(cur, raw[i])
	}
	if len(cur) == 0 {
		return nil, fmt.Errorf("json path %q contains an empty trailing segment", raw)
	}
	segs = append(segs, string(cur))
	if len(segs) > MaxJSONPathSegments {
		return nil, fmt.Errorf("json path %q exceeds %d segments", raw, MaxJSONPathSegments)
	}
	return segs, nil
}

func validateBodyValueOp(kind, target, op, value string, ci bool, maxInspect int64) error {
	switch op {
	case "present", "absent":
		if value != "" || ci {
			return fmt.Errorf("%s %s condition on %q takes no value", kind, op, target)
		}
	case "equals", "not_equals", "contains":
		if value == "" || len(value) > MaxBodyLiteralBytes || !printableASCII.MatchString(value) {
			return fmt.Errorf("%s %s value for %q must be 1 to %d printable ASCII bytes", kind, op, target, MaxBodyLiteralBytes)
		}
	case "regex", "not_regex":
		if value == "" || !printableASCII.MatchString(value) {
			return fmt.Errorf("%s %s pattern for %q must be non-empty printable ASCII", kind, op, target)
		}
		if err := CheckBodyPattern(value, ci, maxInspect); err != nil {
			return fmt.Errorf("%s %s for %q: %w", kind, op, target, err)
		}
	case "longer_than":
		if ci {
			return fmt.Errorf("%s longer_than condition on %q does not support ascii_case_insensitive", kind, target)
		}
		if _, err := ParseLengthBound(value); err != nil {
			return fmt.Errorf("%s longer_than condition on %q: %w", kind, target, err)
		}
	default:
		return fmt.Errorf("unknown %s operator %q", kind, op)
	}
	return nil
}

func validateFormConditions(conds []FormCondition, maxInspect int64) error {
	if len(conds) > MaxBodyFormConds {
		return fmt.Errorf("body clause allows at most %d form conditions", MaxBodyFormConds)
	}
	seen := map[string]bool{}
	for _, c := range conds {
		if c.Name == "" || len(c.Name) > 128 || !printableASCII.MatchString(c.Name) {
			return fmt.Errorf("form field name %q must be 1 to 128 printable ASCII bytes", c.Name)
		}
		if err := validateBodyValueOp("form", c.Name, c.Op, c.Value, c.CaseInsensitive, maxInspect); err != nil {
			return err
		}
		ci := "0"
		if c.CaseInsensitive {
			ci = "1"
		}
		key := c.Name + "\x00" + c.Op + "\x00" + c.Value + "\x00" + ci
		if seen[key] {
			return fmt.Errorf("duplicate form condition on %q", c.Name)
		}
		seen[key] = true
	}
	return nil
}

func validateMultipartConditions(conds []MultipartCondition, maxInspect int64) error {
	if len(conds) > MaxBodyMultipartConds {
		return fmt.Errorf("body clause allows at most %d multipart conditions", MaxBodyMultipartConds)
	}
	seen := map[string]bool{}
	for _, c := range conds {
		if c.Name == "" || len(c.Name) > 128 || !printableASCII.MatchString(c.Name) {
			return fmt.Errorf("multipart part name %q must be 1 to 128 printable ASCII bytes", c.Name)
		}
		field := c.Field
		if field == "" {
			field = "value"
		}
		if field != "value" && field != "filename" && field != "content_type" {
			return fmt.Errorf("multipart field %q must be value, filename or content_type", c.Field)
		}
		if err := validateBodyValueOp("multipart", c.Name, c.Op, c.Value, c.CaseInsensitive, maxInspect); err != nil {
			return err
		}
		ci := "0"
		if c.CaseInsensitive {
			ci = "1"
		}
		key := c.Name + "\x00" + field + "\x00" + c.Op + "\x00" + c.Value + "\x00" + ci
		if seen[key] {
			return fmt.Errorf("duplicate multipart condition on %q", c.Name)
		}
		seen[key] = true
	}
	return nil
}

func validateJSONConditions(conds []JSONCondition, maxInspect int64) error {
	if len(conds) > MaxBodyJSONConds {
		return fmt.Errorf("body clause allows at most %d json conditions", MaxBodyJSONConds)
	}
	seen := map[string]bool{}
	for _, c := range conds {
		if _, err := SplitJSONPath(c.Path); err != nil {
			return err
		}
		if err := validateBodyValueOp("json", c.Path, c.Op, c.Value, c.CaseInsensitive, maxInspect); err != nil {
			return err
		}
		ci := "0"
		if c.CaseInsensitive {
			ci = "1"
		}
		key := c.Path + "\x00" + c.Op + "\x00" + c.Value + "\x00" + ci
		if seen[key] {
			return fmt.Errorf("duplicate json condition on %q", c.Path)
		}
		seen[key] = true
	}
	return nil
}

// BodyClause inspects the request payload before forwarding
// (representation payload_bytes.v1: bytes after transfer decoding, before
// content decoding). It matches if any literal occurs, the pattern matches,
// all multipart conditions match, all json conditions match, or all form
// conditions match within the first max_inspect_bytes: the three structured
// groups are alternatives, so one clause can hold the same field to the same
// rule in each encoding a route accepts. Inspection that cannot decide is
// indeterminate, and on_indeterminate (deny unless the target allows pass)
// decides; it is never a silent no-match.
type BodyClause struct {
	Representation         string               `json:"representation" schema:"enum=payload_bytes.v1"`
	Literals               []BodyLiteral        `json:"literals,omitempty" schema:"maxItems=8"`
	Pattern                string               `json:"pattern,omitempty" schema:"maxLength=256"`
	PatternCaseInsensitive bool                 `json:"pattern_case_insensitive,omitempty"`
	Multipart              []MultipartCondition `json:"multipart,omitempty" schema:"maxItems=8"`
	JSON                   []JSONCondition      `json:"json,omitempty" schema:"maxItems=8"`
	Form                   []FormCondition      `json:"form,omitempty" schema:"maxItems=8"`
	MaxInspectBytes        int64                `json:"max_inspect_bytes" schema:"min=1;max=1048576"`
	OnIndeterminate        string               `json:"on_indeterminate,omitempty" schema:"enum=deny|pass"`
}

// IndeterminateAction returns the declared indeterminate behavior.
func (b *BodyClause) IndeterminateAction() string {
	if b.OnIndeterminate == "" {
		return BodyIndeterminateDeny
	}
	return b.OnIndeterminate
}

// Validate checks structure and bounds; it compiles the pattern.
func (b *BodyClause) Validate() error {
	if b.Representation != RepresentationPayloadBytes {
		return fmt.Errorf("body representation %q is not supported", b.Representation)
	}
	if len(b.Literals) == 0 && b.Pattern == "" && len(b.Multipart) == 0 && len(b.JSON) == 0 && len(b.Form) == 0 {
		return errors.New("body clause needs at least one literal, pattern, multipart condition, json condition or form condition")
	}
	if len(b.Literals) > MaxBodyLiterals {
		return fmt.Errorf("body clause allows at most %d literals", MaxBodyLiterals)
	}
	for i, l := range b.Literals {
		set := 0
		for _, v := range []string{l.Text, l.Base64, l.Handle} {
			if v != "" {
				set++
			}
		}
		if set != 1 {
			return fmt.Errorf("body literal %d needs exactly one of text, base64 or fragment_handle", i)
		}
		if l.Handle != "" {
			continue
		}
		raw, err := l.Bytes()
		if err != nil {
			return err
		}
		if len(raw) < MinBodyLiteralBytes || len(raw) > MaxBodyLiteralBytes {
			return fmt.Errorf("body literal %d must be %d to %d bytes", i, MinBodyLiteralBytes, MaxBodyLiteralBytes)
		}
		if l.Text != "" && !printableASCII.MatchString(l.Text) {
			return fmt.Errorf("body literal %d text must be printable ASCII; use base64 for other bytes", i)
		}
	}
	if b.MaxInspectBytes < 1 || b.MaxInspectBytes > CeilingMaxInspectBytes {
		return fmt.Errorf("max_inspect_bytes must be within 1-%d", CeilingMaxInspectBytes)
	}
	if b.Pattern != "" {
		if err := CheckBodyPattern(b.Pattern, b.PatternCaseInsensitive, b.MaxInspectBytes); err != nil {
			return err
		}
	}
	if err := validateMultipartConditions(b.Multipart, b.MaxInspectBytes); err != nil {
		return err
	}
	if err := validateJSONConditions(b.JSON, b.MaxInspectBytes); err != nil {
		return err
	}
	if err := validateFormConditions(b.Form, b.MaxInspectBytes); err != nil {
		return err
	}
	switch b.OnIndeterminate {
	case "", BodyIndeterminateDeny, BodyIndeterminatePass:
	default:
		return fmt.Errorf("on_indeterminate must be deny or pass")
	}
	return nil
}

// CheckBodyPattern accepts only RE2 expressions within the body pattern
// bounds: at most MaxBodyPatternBytes, no repetition count above
// MaxBodyPatternRepeat, at most MaxBodyPatternInsts compiled instructions,
// and instructions times maxInspect at most MaxBodyPatternCost. RE2 has no
// backreferences or lookaround and matches in linear time.
func CheckBodyPattern(pattern string, caseInsensitive bool, maxInspect int64) error {
	if len(pattern) > MaxBodyPatternBytes {
		return fmt.Errorf("body pattern exceeds %d bytes", MaxBodyPatternBytes)
	}
	flags := syntax.Perl
	if caseInsensitive {
		flags |= syntax.FoldCase
	}
	re, err := syntax.Parse(pattern, flags)
	if err != nil {
		return fmt.Errorf("body pattern is not a supported RE2 expression: %v", errorCode(err))
	}
	if n := maxRepeat(re); n > MaxBodyPatternRepeat {
		return fmt.Errorf("body pattern repetition count %d exceeds %d", n, MaxBodyPatternRepeat)
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		return fmt.Errorf("body pattern does not compile: %v", errorCode(err))
	}
	if len(prog.Inst) > MaxBodyPatternInsts {
		return fmt.Errorf("body pattern compiles to %d instructions; at most %d", len(prog.Inst), MaxBodyPatternInsts)
	}
	if cost := int64(len(prog.Inst)) * maxInspect; cost > MaxBodyPatternCost {
		return fmt.Errorf("body pattern compiles to %d instructions; with max_inspect_bytes %d that exceeds the matching cost bound (at most %d instructions)",
			len(prog.Inst), maxInspect, MaxBodyPatternCost/maxInspect)
	}
	return nil
}

func errorCode(err error) string {
	var se *syntax.Error
	if errors.As(err, &se) {
		return string(se.Code)
	}
	return "invalid"
}

func maxRepeat(re *syntax.Regexp) int {
	n := 0
	if re.Op == syntax.OpRepeat {
		n = max(re.Min, re.Max)
	}
	for _, sub := range re.Sub {
		n = max(n, maxRepeat(sub))
	}
	return n
}

// CompiledSource is the gateway form of a source clause. It applies only
// while the gateway's trust rule and revision equal the ones the policy was
// authorized under; a gateway with another trust revision rejects it.
type CompiledSource struct {
	Prefixes      []string `json:"prefixes" schema:"minItems=1;maxItems=8;itemMaxLength=18"`
	TrustRule     string   `json:"trust_rule" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	TrustRevision int      `json:"trust_revision" schema:"min=1"`
}

// CompiledLiteral is a resolved body literal. Policy revisions and gateway
// caches holding it are sealed at rest.
type CompiledLiteral struct {
	Base64          string `json:"base64" schema:"maxLength=344"`
	CaseInsensitive bool   `json:"ascii_case_insensitive,omitempty"`
}

// CompiledBody is the gateway form of a body clause.
type CompiledBody struct {
	Representation         string               `json:"representation" schema:"enum=payload_bytes.v1"`
	Matcher                string               `json:"matcher" schema:"enum=drost.sentry.body-matcher.v1|drost.sentry.body-matcher.v2"`
	Mode                   string               `json:"mode" schema:"enum=pre_forward"`
	Literals               []CompiledLiteral    `json:"literals,omitempty" schema:"maxItems=8"`
	Pattern                string               `json:"pattern,omitempty" schema:"maxLength=256"`
	PatternCaseInsensitive bool                 `json:"pattern_case_insensitive,omitempty"`
	Multipart              []MultipartCondition `json:"multipart,omitempty" schema:"maxItems=8"`
	JSON                   []JSONCondition      `json:"json,omitempty" schema:"maxItems=8"`
	Form                   []FormCondition      `json:"form,omitempty" schema:"maxItems=8"`
	MaxInspectBytes        int64                `json:"max_inspect_bytes" schema:"min=1;max=1048576"`
	OnIndeterminate        string               `json:"on_indeterminate" schema:"enum=deny|pass"`
}

// Validate checks the compiled body clause before installation.
func (b *CompiledBody) Validate() error {
	if b.Representation != RepresentationPayloadBytes || b.Mode != InspectModePreForward {
		return errors.New("unsupported body representation or inspection mode")
	}
	if !KnownBodyMatcher(b.Matcher) {
		return fmt.Errorf("unsupported body matcher %q", b.Matcher)
	}
	if len(b.Literals) == 0 && b.Pattern == "" && len(b.Multipart) == 0 && len(b.JSON) == 0 && len(b.Form) == 0 {
		return errors.New("compiled body clause has no literal, pattern, multipart, json or form condition")
	}
	for _, l := range b.Literals {
		raw, err := base64.StdEncoding.DecodeString(l.Base64)
		if err != nil || len(raw) < MinBodyLiteralBytes || len(raw) > MaxBodyLiteralBytes {
			return errors.New("compiled body literal is malformed or out of bounds")
		}
	}
	if b.MaxInspectBytes < 1 || b.MaxInspectBytes > CeilingMaxInspectBytes {
		return errors.New("compiled max_inspect_bytes is out of bounds")
	}
	if b.Pattern != "" {
		if err := CheckBodyPattern(b.Pattern, b.PatternCaseInsensitive, b.MaxInspectBytes); err != nil {
			return err
		}
	}
	if err := validateMultipartConditions(b.Multipart, b.MaxInspectBytes); err != nil {
		return err
	}
	if err := validateJSONConditions(b.JSON, b.MaxInspectBytes); err != nil {
		return err
	}
	if err := validateFormConditions(b.Form, b.MaxInspectBytes); err != nil {
		return err
	}
	if b.OnIndeterminate != BodyIndeterminateDeny && b.OnIndeterminate != BodyIndeterminatePass {
		return errors.New("compiled on_indeterminate must be deny or pass")
	}
	return nil
}

func (s *CompiledSource) validate() error {
	if len(s.Prefixes) == 0 || len(s.Prefixes) > MaxSourceCIDRs || !ValidName(s.TrustRule) || s.TrustRevision < 1 {
		return errors.New("compiled source clause is malformed")
	}
	for _, p := range s.Prefixes {
		parsed, err := ParseSourcePrefix(p)
		if err != nil || parsed.String() != p {
			return errors.New("compiled source prefix is not canonical")
		}
	}
	return nil
}

// Executor rollout states (docs/e02-edge-contract.md section 5).
const (
	RolloutLegacy     = "legacy"
	RolloutMembership = "membership"

	ExecPending        = "pending"
	ExecApplied        = "applied"
	ExecRejected       = "rejected"
	ExecUnknown        = "unknown"
	ExecRemovalPending = "removal_pending"
	ExecRemoved        = "removed"
)

// ExecutorRollout is one eligible executor's view of one control.
type ExecutorRollout struct {
	Executor    string     `json:"executor" schema:"pattern=^pr_[a-z2-7]{26}$"`
	Gateway     string     `json:"gateway" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	State       string     `json:"state" schema:"enum=pending|applied|rejected|unknown|removal_pending|removed"`
	SetRevision uint64     `json:"set_revision,omitempty"`
	Instance    string     `json:"instance,omitempty" schema:"maxLength=64"`
	AckedAt     *time.Time `json:"acked_at,omitempty"`
	Error       string     `json:"error,omitempty" schema:"maxLength=256"`
}

// Rollout is the per-executor installation state of a control. In legacy
// mode (no gateway membership on the target) any executor acknowledgment
// counts, as in E01, and the action says so.
type Rollout struct {
	Mode       string            `json:"mode" schema:"enum=legacy|membership"`
	Generation uint64            `json:"membership_generation,omitempty"`
	Eligible   int               `json:"eligible_executors" schema:"min=0"`
	Applied    int               `json:"applied_executors" schema:"min=0"`
	Removed    int               `json:"removed_executors,omitempty" schema:"min=0"`
	Executors  []ExecutorRollout `json:"executors" schema:"maxItems=16"`
}

// VerificationScope (E02) is the rollout a verification observed: the
// policy revision it probed, the target's desired set revision when probing
// began (recorded only), and what each gateway enforced: under membership
// the generation and every eligible executor with its instance and the
// effective policy of the set revision it last acknowledged; without
// membership (legacy) the effective policy last acknowledged on the target.
// A verification is current only while its scope is: a result whose scope
// changed before it was recorded promotes nothing, and a stored result is
// retired when its scope changes; both are kept as superseded_verification
// and the current scope is verified again (EC-14 EL-03, EL2-01).
type VerificationScope struct {
	PolicyRevision       int    `json:"policy_revision" schema:"min=1"`
	SetRevision          uint64 `json:"set_revision"`
	MembershipGeneration uint64 `json:"membership_generation,omitempty"`
	// Effect (legacy rollout only) is the effective-policy digest of the
	// newest set revision any executor of the target acknowledged.
	Effect    string             `json:"effect,omitempty" schema:"maxLength=64"`
	Executors []VerifiedExecutor `json:"executors" schema:"maxItems=16"`
}

// VerifiedExecutor is one eligible executor in a verification scope: its
// instance, the set revision it last acknowledged, and that revision's
// effective-policy digest (EffectDigest).
type VerifiedExecutor struct {
	Executor    string `json:"executor" schema:"pattern=^pr_[a-z2-7]{26}$"`
	Gateway     string `json:"gateway" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Instance    string `json:"instance,omitempty" schema:"maxLength=64"`
	SetRevision uint64 `json:"acked_set_revision,omitempty"`
	Effect      string `json:"effect,omitempty" schema:"maxLength=64"`
}

// ScopeChange describes how cur differs from s ("" when the scope is the
// same). The set revision is not compared: a revision that changes no
// enforced policy (a simulate-mode control, a bookkeeping bump) leaves the
// effective-policy digests equal.
func (s *VerificationScope) ScopeChange(cur VerificationScope) string {
	switch {
	case s == nil:
		return "the result names no scope"
	case s.PolicyRevision != cur.PolicyRevision:
		return fmt.Sprintf("policy revision %d is now %d", s.PolicyRevision, cur.PolicyRevision)
	case s.MembershipGeneration != cur.MembershipGeneration:
		return fmt.Sprintf("membership generation %d is now %d", s.MembershipGeneration, cur.MembershipGeneration)
	case len(s.Executors) != len(cur.Executors):
		return fmt.Sprintf("%d eligible executors are now %d", len(s.Executors), len(cur.Executors))
	case s.Effect != cur.Effect:
		return "the target acknowledged a different effective policy set"
	}
	for i, e := range s.Executors {
		c := cur.Executors[i]
		if e.Executor != c.Executor {
			return "the eligible executors changed"
		}
		if e.Instance != c.Instance {
			return fmt.Sprintf("gateway %s instance %s is now %s", c.Gateway, e.Instance, c.Instance)
		}
		if e.Effect != c.Effect {
			return fmt.Sprintf("gateway %s now enforces a different effective policy set (set revision %d, was %d)", c.Gateway, c.SetRevision, e.SetRevision)
		}
	}
	return ""
}

// EffectivePolicy is what decides the observable effect of every control on
// a target at a gateway: the protected scope and each enforce-mode policy
// (deny or exemption) in the set. Simulate-mode policies never change a
// gateway's answer and are not part of it.
type EffectivePolicy struct {
	Protected ProtectedScope   `json:"protected"`
	Policies  []PolicyRevision `json:"policies"`
}

// PolicyRevision names one policy revision.
type PolicyRevision struct {
	PolicyID string `json:"policy_id"`
	Revision int    `json:"revision"`
}

// EffectDigest is the hex SHA-256 of p's canonical JSON with the policies
// in policy ID order (the order gateways evaluate them in).
func EffectDigest(p EffectivePolicy) string {
	sort.Slice(p.Policies, func(i, j int) bool { return p.Policies[i].PolicyID < p.Policies[j].PolicyID })
	data, _ := json.Marshal(p)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ExecutorInstance identifies one gateway executor process. Lineage is
// random per state directory; Counter increases at every process start.
type ExecutorInstance struct {
	Lineage string `json:"lineage" schema:"pattern=^[a-z2-7]{26}$"`
	Counter uint64 `json:"counter" schema:"min=1"`
}

// String returns lineage/counter.
func (i ExecutorInstance) String() string { return fmt.Sprintf("%s/%d", i.Lineage, i.Counter) }

// FormatGatewayMembership identifies the per-target gateway membership.
const FormatGatewayMembership = "drost.sentry.gateway-membership.v1"

// MaxGatewayMembers bounds a target's eligible executors.
const MaxGatewayMembers = 16

// GatewayMember is one eligible executor of a target.
type GatewayMember struct {
	Name         string `json:"name" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Executor     string `json:"executor" schema:"pattern=^pr_[a-z2-7]{26}$"`
	ProbeBaseURL string `json:"probe_base_url,omitempty" schema:"pattern=^https?://(127\\.0\\.0\\.1|localhost|\\[::1\\]|[a-z0-9.-]+):[0-9]{2,5}$"`
}

// GatewayMembership lists the executors a target's rollout must reach.
// Generation is assigned by the platform and changes with every update; an
// update must name the current generation.
type GatewayMembership struct {
	Format     string          `json:"format" schema:"enum=drost.sentry.gateway-membership.v1"`
	Target     string          `json:"target" schema:"pattern=^[a-z0-9][a-z0-9-]{0,62}$"`
	Generation uint64          `json:"generation"`
	Gateways   []GatewayMember `json:"gateways" schema:"maxItems=16"`
	UpdatedAt  time.Time       `json:"updated_at"`
	UpdatedBy  string          `json:"updated_by,omitempty" schema:"pattern=^pr_[a-z2-7]{26}$"`
}

// Validate checks names and executors are unique.
func (m *GatewayMembership) Validate() error {
	names, execs := map[string]bool{}, map[string]bool{}
	for _, g := range m.Gateways {
		if names[g.Name] || execs[g.Executor] {
			return fmt.Errorf("gateway %s or its executor is listed twice", g.Name)
		}
		names[g.Name], execs[g.Executor] = true, true
	}
	return nil
}
