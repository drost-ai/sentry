// Command sentry-match validates and evaluates candidate Sentry request
// predicates offline against a JSONL suite of sample HTTP exchanges using the
// platform's exact canonicalization, compilation, RE2 cost bounds and matcher.
//
// A sample gives the request as it goes on the wire. Its body is either text
// (body) or exact bytes (body_base64); the bytes win when both are given, so
// a binary upload is matched as the gateway would see it. A sample with a
// field this build does not know is refused, never read in part.
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/bodymatch"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/policy"
)

// features names what this build understands, so a caller can refuse a build
// that would silently ignore part of a sample (an older build drops
// body_base64 and matches an empty body).
var features = []string{"body_base64", "body_encoding_dispatch", "body_form", "body_json", "body_multipart", "body_stream", "conditions", "field_length", "field_negation", "indeterminate_reason", "json_lone_surrogate", "multipart_strict_boundary", "path_case_insensitive", "query_map_encoding", "strict_samples"}

type sampleRequest struct {
	Label       string            `json:"label,omitempty"`
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	RawQuery    string            `json:"raw_query,omitempty"`
	Query       map[string]string `json:"query,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Body        string            `json:"body,omitempty"`
	BodyBase64  string            `json:"body_base64,omitempty"`
	ExpectMatch *bool             `json:"expect_match,omitempty"`
	// What the application answered, as a Drost Loop HTTP exchange records
	// it. Accepted so an exchange can be given as it is; not used here.
	ExpectedStatus         *int              `json:"expected_status,omitempty"`
	ExpectedBodyContains   string            `json:"expected_body_contains,omitempty"`
	ExpectedHeaderContains map[string]string `json:"expected_header_contains,omitempty"`
}

type sampleResult struct {
	Index          int    `json:"index"`
	Label          string `json:"label,omitempty"`
	Method         string `json:"method"`
	CanonicalPath  string `json:"canonical_path"`
	CanonicalQuery string `json:"canonical_query"`
	// Outcome is the matcher's own answer: match, no_match or indeterminate.
	Outcome string `json:"outcome"`
	// Matched is what the gateway does with that answer: an indeterminate
	// request matches a deny and does not match an exemption.
	Matched bool `json:"matched"`
	// Reasons say why a clause could not be decided: "path:...", "query:..."
	// or "body:...". Set when the outcome is indeterminate, and when an
	// indeterminate body was let pass by on_indeterminate.
	Reasons []string `json:"reasons,omitempty"`
	// BodyOutcome is the body clause's own result, when it was evaluated.
	BodyOutcome string `json:"body_outcome,omitempty"`
	// BodyPassed: the body was indeterminate and on_indeterminate is pass,
	// so the predicate did not apply to this request.
	BodyPassed bool `json:"body_passed,omitempty"`
	// BodyStreamed: the body is longer than the inspection limit, and the
	// clause was decided on its parts as a gateway decides them while it
	// forwards the body.
	BodyStreamed bool `json:"body_streamed,omitempty"`
	// BodyBytes is the length of the body the sample carried.
	BodyBytes       int   `json:"body_bytes"`
	ExpectMatch     *bool `json:"expect_match,omitempty"`
	ExpectationPass bool  `json:"expectation_pass"`
}

type matchReport struct {
	Valid    bool     `json:"valid"`
	Error    string   `json:"error,omitempty"`
	Features []string `json:"features"`
	// Matcher is the body matcher this build decides with. What it says of a
	// request body is what a gateway does only if the gateway decides with
	// the same one (the platform's is in GET /v1/capabilities).
	Matcher  string                  `json:"matcher"`
	Compiled *contract.CompiledMatch `json:"compiled,omitempty"`
	// Conditions is the predicate's clause count, as a grant's
	// max_predicate_conditions counts it.
	Conditions            int            `json:"conditions"`
	Total                 int            `json:"total"`
	MatchedCount          int            `json:"matched_count"`
	UnmatchedCount        int            `json:"unmatched_count"`
	IndeterminateCount    int            `json:"indeterminate_count"`
	AllExpectationsPassed bool           `json:"all_expectations_passed"`
	FailedExpectations    int            `json:"failed_expectations"`
	Results               []sampleResult `json:"results,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is the whole command: the report goes to stdout and the exit code is
// returned. 0: valid and every expectation held; 3: an expectation failed;
// 1: the predicate or a sample could not be used; 2: usage.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sentry-match", flag.ContinueOnError)
	fs.SetOutput(stderr)
	predPath := fs.String("predicate", "", "Path to JSON file containing contract.RequestPredicate")
	reqsPath := fs.String("requests", "", "Optional path to JSONL file of sample HTTP requests")
	targetName := fs.String("target", "target", "Target identifier for synthetic TargetConfig")
	maxInspect := fs.Int64("max-inspect-bytes", 65536, "Target body_inspection.max_inspect_bytes ceiling")
	allowIndetPass := fs.Bool("allow-indeterminate-pass", true, "Allow body on_indeterminate=pass")
	kind := fs.String("kind", "deny", "Compilation kind: deny or exemption")
	listFeatures := fs.Bool("features", false, "Print what this build understands and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *listFeatures {
		return write(stdout, matchReport{Valid: true, Features: features, Matcher: bodymatch.Version, AllExpectationsPassed: true}, 0)
	}
	fail := func(code int, format string, a ...any) int {
		return write(stdout, matchReport{Valid: false, Features: features, Matcher: bodymatch.Version, Error: fmt.Sprintf(format, a...)}, code)
	}
	if *predPath == "" {
		return fail(2, "-predicate flag is required")
	}
	if *kind != "deny" && *kind != "exemption" {
		return fail(2, "-kind must be deny or exemption")
	}

	rawPred, err := os.ReadFile(*predPath)
	if err != nil {
		return fail(1, "read predicate: %v", err)
	}
	var pred contract.RequestPredicate
	if err := decodeStrict(rawPred, &pred); err != nil {
		return fail(1, "decode predicate JSON: %v", err)
	}
	if err := pred.Validate(); err != nil {
		return fail(1, "predicate validation failed: %v", err)
	}

	cfg := contract.TargetConfig{
		Format: contract.FormatTargetConfigV2,
		Target: *targetName,
		BodyInspection: &contract.BodyInspectionPolicy{
			MaxInspectBytes:        *maxInspect,
			AllowIndeterminatePass: *allowIndetPass,
		},
	}
	compiled, err := action.Compile(nil, cfg, &pred, *kind)
	if err != nil {
		return fail(1, "compile predicate failed: %v", err)
	}

	rep := matchReport{
		Matcher:               bodymatch.Version,
		Valid:                 true,
		Features:              features,
		Compiled:              &compiled,
		Conditions:            pred.Conditions(),
		AllExpectationsPassed: true,
	}

	if *reqsPath != "" {
		f, err := os.Open(*reqsPath)
		if err != nil {
			return fail(1, "open requests file: %v", err)
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
		idx, lineNo := 0, 0
		for scanner.Scan() {
			lineNo++
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			var sr sampleRequest
			if err := decodeStrict([]byte(line), &sr); err != nil {
				return fail(1, "decode request on line %d: %v", lineNo, err)
			}
			res, err := evaluateSample(idx, sr, &compiled)
			if err != nil {
				return fail(1, "request on line %d: %v", lineNo, err)
			}
			rep.Total++
			if res.Matched {
				rep.MatchedCount++
			} else {
				rep.UnmatchedCount++
			}
			if res.Outcome == "indeterminate" {
				rep.IndeterminateCount++
			}
			if !res.ExpectationPass {
				rep.AllExpectationsPassed = false
				rep.FailedExpectations++
			}
			rep.Results = append(rep.Results, res)
			idx++
		}
		if err := scanner.Err(); err != nil {
			return fail(1, "scan requests: %v", err)
		}
	}

	code := 0
	if !rep.AllExpectationsPassed {
		code = 3
	}
	return write(stdout, rep, code)
}

// decodeStrict decodes one JSON value and refuses unknown fields and
// anything after the value.
func decodeStrict(raw []byte, into any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("unexpected data after the JSON value")
	}
	return nil
}

// wireQuery is the sample's query string as it goes on the wire: raw_query
// as given, or the query map encoded as a form, names in order.
func wireQuery(sr sampleRequest) string {
	if raw := strings.TrimPrefix(sr.RawQuery, "?"); raw != "" {
		return raw
	}
	names := make([]string, 0, len(sr.Query))
	for name := range sr.Query {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, url.QueryEscape(name)+"="+url.QueryEscape(sr.Query[name]))
	}
	return strings.Join(parts, "&")
}

// bodyOf is the sample's body as bytes: body_base64 decoded when given,
// otherwise the text of body.
func bodyOf(sr sampleRequest) ([]byte, error) {
	if sr.BodyBase64 == "" {
		return []byte(sr.Body), nil
	}
	raw, err := base64.StdEncoding.DecodeString(sr.BodyBase64)
	if err != nil {
		return nil, fmt.Errorf("body_base64 is not standard base64: %v", err)
	}
	return raw, nil
}

func evaluateSample(idx int, sr sampleRequest, compiled *contract.CompiledMatch) (sampleResult, error) {
	method := strings.ToUpper(strings.TrimSpace(sr.Method))
	if method == "" {
		method = "GET"
	}
	uri := sr.Path
	if uri == "" {
		uri = "/"
	}
	if rawQ := wireQuery(sr); rawQ != "" && !strings.Contains(uri, "?") {
		uri = uri + "?" + rawQ
	}

	hdr := make(http.Header)
	for k, v := range sr.Headers {
		hdr.Add(k, v)
	}
	if sr.ContentType != "" && hdr.Get("Content-Type") == "" {
		hdr.Set("Content-Type", sr.ContentType)
	}

	bodyBytes, err := bodyOf(sr)
	if err != nil {
		return sampleResult{}, err
	}
	req := policy.FromHTTP(method, uri, hdr)
	var rest []byte // the body beyond what a gateway holds for inspection
	if compiled.Body != nil {
		maxB := compiled.Body.MaxInspectBytes
		if maxB <= 0 {
			maxB = int64(len(bodyBytes))
		}
		req.Body = &bodymatch.Body{
			Prefix:          bodyBytes,
			Complete:        true,
			ContentEncoding: hdr.Values("Content-Encoding"),
			ContentType:     hdr.Get("Content-Type"),
			ContentTypes:    hdr.Values("Content-Type"),
		}
		if int64(len(bodyBytes)) > maxB {
			req.Body.Prefix, req.Body.Complete, req.Body.Stop = bodyBytes[:maxB], false, contract.InspectStopLimit
			rest = bodyBytes[maxB:]
		}
	}

	// As a gateway decides a request it forwards: on the inspected prefix, and where a clause
	// on the parts of a longer body is left undecided by it, on the rest of the body as well.
	detail := policy.EvaluateWhole(compiled, &req, rest)
	matched := detail.Outcome == policy.Match || detail.Outcome == policy.Indeterminate && compiled.OnIndeterminate == "match"
	outLabel := "no_match"
	switch detail.Outcome {
	case policy.Match:
		outLabel = "match"
	case policy.Indeterminate:
		outLabel = "indeterminate"
	}
	expPass := true
	if sr.ExpectMatch != nil && *sr.ExpectMatch != matched {
		expPass = false
	}

	var qParts []string
	for _, qp := range req.Query.Params {
		qParts = append(qParts, qp.Name+"="+qp.Value)
	}

	res := sampleResult{
		Index:           idx,
		Label:           sr.Label,
		Method:          method,
		CanonicalPath:   req.Path.Canonical,
		CanonicalQuery:  strings.Join(qParts, "&"),
		Outcome:         outLabel,
		Matched:         matched,
		BodyPassed:      detail.BodyPassed,
		BodyStreamed:    detail.BodyStreamed,
		BodyBytes:       len(bodyBytes),
		ExpectMatch:     sr.ExpectMatch,
		ExpectationPass: expPass,
	}
	if detail.Body != nil {
		res.BodyOutcome = detail.Body.Outcome
	}
	if detail.Outcome == policy.Indeterminate || detail.BodyPassed {
		if compiled.Path != nil && !req.Path.Determinate {
			res.Reasons = append(res.Reasons, "path:"+req.Path.Reason)
		}
		if len(compiled.Query) > 0 && !req.Query.Determinate {
			res.Reasons = append(res.Reasons, "query:"+req.Query.Reason)
		}
		if detail.Body != nil && detail.Body.Outcome == contract.InspectIndeterminate {
			res.Reasons = append(res.Reasons, "body:"+detail.Body.Reason)
		}
	}
	return res, nil
}

func write(stdout io.Writer, rep matchReport, code int) int {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
	return code
}
