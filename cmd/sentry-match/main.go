// Command sentry-match validates and evaluates candidate Sentry request
// predicates offline against a JSONL suite of sample HTTP exchanges using the
// platform's exact canonicalization, compilation, RE2 cost bounds and matcher.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/drost-ai/sentry/internal/action"
	"github.com/drost-ai/sentry/internal/bodymatch"
	"github.com/drost-ai/sentry/internal/contract"
	"github.com/drost-ai/sentry/internal/policy"
)

type sampleRequest struct {
	Label       string            `json:"label,omitempty"`
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	RawQuery    string            `json:"raw_query,omitempty"`
	Query       map[string]string `json:"query,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Body        string            `json:"body,omitempty"`
	ExpectMatch *bool             `json:"expect_match,omitempty"`
}

type sampleResult struct {
	Index           int    `json:"index"`
	Label           string `json:"label,omitempty"`
	Method          string `json:"method"`
	CanonicalPath   string `json:"canonical_path"`
	CanonicalQuery  string `json:"canonical_query"`
	Outcome         string `json:"outcome"`
	Matched         bool   `json:"matched"`
	ExpectMatch     *bool  `json:"expect_match,omitempty"`
	ExpectationPass bool   `json:"expectation_pass"`
}

type matchReport struct {
	Valid                 bool                    `json:"valid"`
	Error                 string                  `json:"error,omitempty"`
	Compiled              *contract.CompiledMatch `json:"compiled,omitempty"`
	Total                 int                     `json:"total"`
	MatchedCount          int                     `json:"matched_count"`
	UnmatchedCount        int                     `json:"unmatched_count"`
	AllExpectationsPassed bool                    `json:"all_expectations_passed"`
	FailedExpectations    int                     `json:"failed_expectations"`
	Results               []sampleResult          `json:"results,omitempty"`
}

func main() {
	predPath := flag.String("predicate", "", "Path to JSON file containing contract.RequestPredicate")
	reqsPath := flag.String("requests", "", "Optional path to JSONL file of sample HTTP requests")
	targetName := flag.String("target", "target", "Target identifier for synthetic TargetConfig")
	maxInspect := flag.Int64("max-inspect-bytes", 65536, "Target body_inspection.max_inspect_bytes ceiling")
	allowIndetPass := flag.Bool("allow-indeterminate-pass", true, "Allow body on_indeterminate=pass")
	kind := flag.String("kind", "deny", "Compilation kind: deny or exemption")
	flag.Parse()

	if *predPath == "" {
		writeReportAndExit(matchReport{Valid: false, Error: "-predicate flag is required"}, 2)
	}

	rawPred, err := os.ReadFile(*predPath)
	if err != nil {
		writeReportAndExit(matchReport{Valid: false, Error: fmt.Sprintf("read predicate: %v", err)}, 1)
	}
	var pred contract.RequestPredicate
	dec := json.NewDecoder(strings.NewReader(string(rawPred)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pred); err != nil {
		writeReportAndExit(matchReport{Valid: false, Error: fmt.Sprintf("decode predicate JSON: %v", err)}, 1)
	}
	if err := pred.Validate(); err != nil {
		writeReportAndExit(matchReport{Valid: false, Error: fmt.Sprintf("predicate validation failed: %v", err)}, 1)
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
		writeReportAndExit(matchReport{Valid: false, Error: fmt.Sprintf("compile predicate failed: %v", err)}, 1)
	}

	rep := matchReport{
		Valid:                 true,
		Compiled:              &compiled,
		AllExpectationsPassed: true,
	}

	if *reqsPath != "" {
		f, err := os.Open(*reqsPath)
		if err != nil {
			writeReportAndExit(matchReport{Valid: false, Error: fmt.Sprintf("open requests file: %v", err)}, 1)
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
		idx := 0
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			var sr sampleRequest
			if err := json.Unmarshal([]byte(line), &sr); err != nil {
				writeReportAndExit(matchReport{Valid: false, Error: fmt.Sprintf("decode request line %d: %v", idx, err)}, 1)
			}
			res := evaluateSample(idx, sr, &compiled)
			rep.Total++
			if res.Matched {
				rep.MatchedCount++
			} else {
				rep.UnmatchedCount++
			}
			if !res.ExpectationPass {
				rep.AllExpectationsPassed = false
				rep.FailedExpectations++
			}
			rep.Results = append(rep.Results, res)
			idx++
		}
		if err := scanner.Err(); err != nil {
			writeReportAndExit(matchReport{Valid: false, Error: fmt.Sprintf("scan requests: %v", err)}, 1)
		}
	}

	code := 0
	if !rep.AllExpectationsPassed {
		code = 3
	}
	writeReportAndExit(rep, code)
}

func evaluateSample(idx int, sr sampleRequest, compiled *contract.CompiledMatch) sampleResult {
	method := strings.ToUpper(strings.TrimSpace(sr.Method))
	if method == "" {
		method = "GET"
	}
	uri := sr.Path
	if uri == "" {
		uri = "/"
	}
	rawQ := strings.TrimPrefix(sr.RawQuery, "?")
	if rawQ == "" && len(sr.Query) > 0 {
		var parts []string
		for k, v := range sr.Query {
			parts = append(parts, k+"="+v)
		}
		rawQ = strings.Join(parts, "&")
	}
	if rawQ != "" && !strings.Contains(uri, "?") {
		uri = uri + "?" + rawQ
	}

	hdr := make(http.Header)
	for k, v := range sr.Headers {
		hdr.Add(k, v)
	}
	if sr.ContentType != "" && hdr.Get("Content-Type") == "" {
		hdr.Set("Content-Type", sr.ContentType)
	}

	req := policy.FromHTTP(method, uri, hdr)
	if compiled.Body != nil {
		bodyBytes := []byte(sr.Body)
		maxB := compiled.Body.MaxInspectBytes
		if maxB <= 0 {
			maxB = int64(len(bodyBytes))
		}
		if int64(len(bodyBytes)) <= maxB {
			req.Body = &bodymatch.Body{
				Prefix:          bodyBytes,
				Complete:        true,
				ContentEncoding: hdr.Values("Content-Encoding"),
			}
		} else {
			req.Body = &bodymatch.Body{
				Prefix:          bodyBytes[:maxB],
				Complete:        false,
				Stop:            contract.InspectStopLimit,
				ContentEncoding: hdr.Values("Content-Encoding"),
			}
		}
	}

	detail := policy.EvaluateDetail(compiled, &req)
	matched, _ := policy.Matches(compiled, &req)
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

	return sampleResult{
		Index:           idx,
		Label:           sr.Label,
		Method:          method,
		CanonicalPath:   req.Path.Canonical,
		CanonicalQuery:  strings.Join(qParts, "&"),
		Outcome:         outLabel,
		Matched:         matched,
		ExpectMatch:     sr.ExpectMatch,
		ExpectationPass: expPass,
	}
}

func writeReportAndExit(rep matchReport, code int) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
	os.Exit(code)
}
