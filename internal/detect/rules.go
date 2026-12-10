// Package detect is the platform's deterministic detection consumer. It
// reads committed observations from the journal, evaluates generic HTTP
// rules, maintains incident state with stable revisions, and appends
// incident and escalation events in the same transaction as its checkpoint.
//
// Rules are generic: they look at request/response structure and content,
// never at a particular route, vendor, fixture or challenge identity. They
// keep three things apart: ordinary activity (no signal), attempted
// behavior and observed consequences; and they mark reflected input so it is
// not mistaken for a server-side effect. Rule classes were informed by the
// predecessor's HTTP detectors (concepts only; no code copied).
package detect

import (
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/httprules"
)

// RuleSetVersion identifies the rule set; it is part of every incident.
const RuleSetVersion = "drost.sentry.http-rules.v1"

// Input is one decoded observation as rules see it. Rules receive bounded
// prefixes of bodies (features.BodyInspectBytes), never whole bodies.
type Input struct {
	EvidenceID string
	Target     string
	SourceKey  string
	RequestID  string // Sentry request ID (v2); stages of one transaction share it
	// Partial marks input from a transaction still open (an open-stage
	// record or a segment): bodies hold only what had arrived.
	Partial            bool
	ObservedAt         time.Time
	LocalDurableAt     time.Time
	Method             string
	RawPath            string
	DecodedPath        string // raw path percent-decoded once, not normalized
	Canonical          string
	PathOK             bool
	PathHandle         string
	Query              []contract.QueryParam
	QueryHandles       map[string]string // param name -> first value handle
	RequestURI         string
	RequestBody        []byte
	ResponseBody       []byte
	ResponseType       string
	Status             int
	Origin             string
	Disposition        string
	ResponseIncomplete bool
	// Detections carries custom finding-linked detection rule matches
	// evaluated at the gateway.
	Detections []contract.DetectionMatch
	// Sensor is set for a sensor observation (E05); the HTTP fields are
	// then empty and the sensor rules apply.
	Sensor *SensorInput
}

// Finding is one rule result for one observation.
type Finding struct {
	RuleID   string
	Version  int
	Class    string
	Severity string
	Facts    []contract.Fact
}

var (
	// traversalRE matches dot-dot sequences inside a value (for example a
	// file parameter). In paths, see pathTraversal.
	traversalRE   = regexp.MustCompile(`(\.\./)|(\.\.\\)|(/\.\.$)|(^\.\.$)`)
	encodedDotsRE = regexp.MustCompile(`(?i)(%2e%2e)|(%2e\.)|(\.%2e)|(\.\.%2f)|(\.\.%5c)|(%c0%ae)|(%252e)`)
	commandRE     = regexp.MustCompile("(?i)(;|\\||&&|\\$\\(|`)\\s*(id|whoami|uname|cat|ls|wget|curl|nc|ncat|bash|sh|ping|sleep|echo|python|perl)\\b")
	sqlRE         = regexp.MustCompile(`(?i)(['"]\s*(or|and)\s+['"]?\w+['"]?\s*=\s*['"]?\w+)|(union\s+(all\s+)?select\s)|(\bsleep\s*\(\s*\d+\s*\))|(\bbenchmark\s*\()|(;\s*drop\s+table\b)|('\s*--)`)
	sensitiveRE   = regexp.MustCompile(`(?i)(^|/)(\.env|\.git/|\.git$|\.svn/|\.hg/|\.aws/|\.ssh/|\.htpasswd|\.htaccess|id_rsa|id_ed25519|wp-config\.php|web\.config|server-status|phpinfo\.php)`)
	passwdRE      = regexp.MustCompile(`(?i)/etc/(passwd|shadow)\b`)
	uidOutputRE   = regexp.MustCompile(`uid=\d+\([a-z_][a-z0-9_-]{0,31}\) gid=\d+\([a-z_][a-z0-9_-]{0,31}\)`)
	passwdLineRE  = regexp.MustCompile(`root:[x*!]?:0:0:`)
)

// Evaluate runs the per-observation rules. It is pure and deterministic.
func Evaluate(in *Input) []Finding {
	var out []Finding
	values := make([]string, 0, len(in.Query)+1)
	for _, p := range in.Query {
		values = append(values, p.Value)
	}
	body := ""
	if isTextual(in.RequestBody) {
		body = string(in.RequestBody)
		values = append(values, body)
		if form, err := url.ParseQuery(body); err == nil {
			for _, vs := range form {
				values = append(values, vs...)
			}
		}
	}

	if pathTraversal(in) || anyMatch(traversalRE, values) {
		out = append(out, Finding{RuleID: "http.path_traversal", Version: 1, Class: contract.ClassAttempt, Severity: "medium", Facts: in.where(traversalRE, values)})
	}
	if anyMatch(commandRE, values) {
		out = append(out, Finding{RuleID: "http.command_injection", Version: 1, Class: contract.ClassAttempt, Severity: "high", Facts: in.where(commandRE, values)})
	}
	if anyMatch(sqlRE, values) {
		out = append(out, Finding{RuleID: "http.sql_injection", Version: 1, Class: contract.ClassAttempt, Severity: "high", Facts: in.where(sqlRE, values)})
	}
	sensitivePath := in.PathOK && sensitiveRE.MatchString(in.Canonical)
	if sensitivePath || passwdRE.MatchString(in.DecodedPath) || anyMatch(passwdRE, values) {
		class, severity := contract.ClassReconnaissance, "low"
		if in.Status >= 200 && in.Status < 300 && in.Origin == contract.OriginUpstream {
			class, severity = contract.ClassAttempt, "medium"
		}
		out = append(out, Finding{RuleID: "http.sensitive_file_probe", Version: 1, Class: class, Severity: severity, Facts: append(in.where(passwdRE, values), contract.Fact{Name: "response_status", Value: itoa(in.Status)})})
	}
	if f, ok := in.outputDisclosure(); ok {
		out = append(out, f)
	}
	for _, dm := range in.Detections {
		facts := []contract.Fact{
			{Name: "custom_rule_id", Value: dm.RuleID},
			{Name: "rule_name", Value: dm.RuleName},
			{Name: "matched_at", Value: "gateway"},
		}
		findingIDs := dm.ExternalFindingIDs
		if len(findingIDs) == 0 && dm.ExternalFindingID != "" {
			findingIDs = []string{dm.ExternalFindingID}
		}
		seenFinding := map[string]bool{}
		for _, fid := range findingIDs {
			if fid != "" && !seenFinding[fid] {
				seenFinding[fid] = true
				facts = append(facts, contract.Fact{Name: "external_finding_id", Value: fid})
			}
		}
		if dm.Indeterminate {
			facts = append(facts, contract.Fact{Name: "indeterminate", Value: "true"})
		}
		out = append(out, Finding{
			RuleID:   "custom." + dm.RuleName,
			Version:  1,
			Class:    dm.Class,
			Severity: dm.Severity,
			Facts:    facts,
		})
	}
	return out
}

// MatchesRequest runs the built-in request-side HTTP detectors purely in
// memory with no storage access. Gateways in hit_only capture mode call it so
// built-in attack signals still trigger full capture and incident escalation.
func MatchesRequest(rawPath string, path contract.PathResult, rawQuery string, reqBody []byte) bool {
	return httprules.MatchesRequest(rawPath, path, rawQuery, reqBody)
}

// pathTraversal flags dot segments that climb above the root, encoded or
// overlong dot sequences and backslash variants. A ".." that stays below the
// root ("/a/b/../c") is ordinary normalization, not an attempt.
func pathTraversal(in *Input) bool {
	if encodedDotsRE.MatchString(in.RawPath) || strings.Contains(in.DecodedPath, "..\\") {
		return true
	}
	for _, note := range contract.CanonicalPath(in.RawPath).Notes {
		if note == contract.NoteAboveRoot {
			return true
		}
	}
	return false
}

// LenientQuery splits a raw query on '&' and ';' and decodes each part
// leniently (an invalid escape keeps the raw text). Detection must see what
// an application might parse, unlike policy matching, which treats such
// queries as indeterminate.
func LenientQuery(raw string) []contract.QueryParam {
	var out []contract.QueryParam
	for _, piece := range strings.FieldsFunc(raw, func(r rune) bool { return r == '&' || r == ';' }) {
		if len(out) == contract.MaxQueryParams {
			break
		}
		name, value, _ := strings.Cut(piece, "=")
		if v, err := url.QueryUnescape(value); err == nil {
			value = v
		}
		if n, err := url.QueryUnescape(name); err == nil {
			name = n
		}
		out = append(out, contract.QueryParam{Name: name, Value: value})
	}
	if decoded, err := url.QueryUnescape(raw); err == nil && raw != "" {
		out = append(out, contract.QueryParam{Name: "", Value: decoded})
	}
	return out
}

// outputDisclosure detects command or account-database output in an
// upstream response. If the same text appears in the request, the response
// merely reflects input: that is a reflection signal, not a consequence.
func (in *Input) outputDisclosure() (Finding, bool) {
	if in.Origin != contract.OriginUpstream || !isTextual(in.ResponseBody) {
		return Finding{}, false
	}
	resp := string(in.ResponseBody)
	match := uidOutputRE.FindString(resp)
	kind := "command_output"
	if match == "" {
		match = passwdLineRE.FindString(resp)
		kind = "account_database"
	}
	if match == "" {
		return Finding{}, false
	}
	facts := []contract.Fact{{Name: "disclosure_kind", Value: kind}, {Name: "response_status", Value: itoa(in.Status)}}
	if in.ResponseIncomplete {
		facts = append(facts, contract.Fact{Name: "response_body", Value: "incomplete"})
	}
	requestText := strings.ToLower(in.RequestURI + "\n" + string(in.RequestBody))
	if decoded, err := url.QueryUnescape(in.RequestURI); err == nil {
		requestText += "\n" + strings.ToLower(decoded)
	}
	if strings.Contains(requestText, strings.ToLower(match)) {
		return Finding{RuleID: "http.reflected_output_marker", Version: 1, Class: contract.ClassReflection, Severity: "info",
			Facts: append(facts, contract.Fact{Name: "interpretation", Value: "response_reflects_request_input"})}, true
	}
	return Finding{RuleID: "http.server_output_disclosure", Version: 1, Class: contract.ClassConsequence, Severity: "critical",
		Facts: append(facts, contract.Fact{Name: "interpretation", Value: "response_contains_output_not_present_in_request"})}, true
}

// where reports which request component matched without disclosing it:
// query parameter names (when token-like) or value handles, or "body"/"path".
func (in *Input) where(re *regexp.Regexp, values []string) []contract.Fact {
	var facts []contract.Fact
	if re.MatchString(in.DecodedPath) {
		facts = append(facts, contract.Fact{Name: "matched_component", Value: "path"})
		if in.PathHandle != "" {
			facts = append(facts, contract.Fact{Name: "path_handle", Value: in.PathHandle})
		}
	}
	for _, p := range in.Query {
		if re.MatchString(p.Value) {
			facts = append(facts, contract.Fact{Name: "matched_component", Value: "query"})
			if h := in.QueryHandles[p.Name]; h != "" {
				facts = append(facts, contract.Fact{Name: "query_value_handle", Value: h})
			}
			break
		}
	}
	if len(in.RequestBody) > 0 && isTextual(in.RequestBody) && re.Match(in.RequestBody) {
		facts = append(facts, contract.Fact{Name: "matched_component", Value: "body"})
	}
	return dedupeFacts(facts)
}

func dedupeFacts(facts []contract.Fact) []contract.Fact {
	seen := map[contract.Fact]bool{}
	out := facts[:0]
	for _, f := range facts {
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

func anyMatch(re *regexp.Regexp, values []string) bool {
	for _, v := range values {
		if re.MatchString(v) {
			return true
		}
	}
	return false
}

func isTextual(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	n := len(b)
	if n > 4096 {
		n = 4096
	}
	control := 0
	for _, c := range b[:n] {
		if c == 0 {
			return false
		}
		if c < 0x09 || (c > 0x0d && c < 0x20) {
			control++
		}
	}
	return control*20 < n
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
