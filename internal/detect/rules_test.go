package detect

import (
	"net/url"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/contract"
)

func input(uri string, reqBody, respBody string, status int) *Input {
	rawPath, rawQuery, _ := contract.RequestTargetPath(uri)
	p := contract.CanonicalPath(rawPath)
	return &Input{
		RawPath: rawPath, DecodedPath: decodeOnce(rawPath), Canonical: p.Canonical, PathOK: p.Determinate,
		Query: LenientQuery(rawQuery), QueryHandles: map[string]string{}, RequestURI: uri,
		RequestBody: []byte(reqBody), ResponseBody: []byte(respBody), Status: status, Origin: contract.OriginUpstream,
	}
}

func ruleIDs(fs []Finding) string {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.RuleID+"/"+f.Class)
	}
	return strings.Join(ids, ",")
}

func TestBenignTrafficProducesNoSignals(t *testing.T) {
	benign := []*Input{
		input("/", "", "drost sentry synthetic fixture\n", 200),
		input("/api/search?q=running+shoes&page=2", "", `{"results":[]}`, 200),
		input("/api/search?q=rock+%26+roll", "", "", 200),
		input("/api/items/42", "", `{"id":"42"}`, 200),
		input("/docs/intro.html", "", "<html>...</html>", 200),
		input("/api/search?q=o%27reilly+books", "", "", 200), // apostrophe alone
		input("/api/search?q=select+a+plan", "", "", 200),    // "select" word alone
		input("/api/search?q=uid+and+gid+explained", "", "", 200),
		input("/upload", "name=report;version=2", `{"bytes":21}`, 200), // semicolon without a command
		input("/blog/2026/10/24/post", "", "", 200),
		input("/a/./b/../c", "", "", 404),       // normalizable, no traversal above root
		input("/api/search?q=a;b", "", "", 200), // semicolon, no command token
	}
	for _, in := range benign {
		if fs := Evaluate(in); len(fs) != 0 {
			t.Errorf("%s: unexpected signals %s", in.RequestURI, ruleIDs(fs))
		}
	}
}

func TestAttemptsAreClassified(t *testing.T) {
	cases := map[string]struct {
		in   *Input
		want string
	}{
		"traversal in path":   {input("/static/..%2f..%2fetc/passwd", "", "", 404), "http.path_traversal/attempt"},
		"above root":          {input("/../../etc/hosts", "", "", 404), "http.path_traversal/attempt"},
		"double encoded dots": {input("/static/%252e%252e/x", "", "", 404), "http.path_traversal/attempt"},
		"traversal in query":  {input("/download?file=../../secret.txt", "", "", 404), "http.path_traversal/attempt"},
		"command injection":   {input("/api/diag?host=127.0.0.1%3Bid", "", "PING 127.0.0.1: synthetic\n", 200), "http.command_injection/attempt"},
		"command in body":     {input("/api/run", "host=1.1.1.1|whoami", "", 200), "http.command_injection/attempt"},
		"sql union":           {input("/api/search?q=1+UNION+SELECT+password+FROM+users", "", "", 200), "http.sql_injection/attempt"},
		"sql tautology":       {input("/login", "user=admin' OR '1'='1&pw=x", "", 401), "http.sql_injection/attempt"},
		"env probe not found": {input("/.env", "", "", 404), "http.sensitive_file_probe/reconnaissance"},
		"git probe served":    {input("/.git/config", "", "[core]", 200), "http.sensitive_file_probe/attempt"},
	}
	for name, tc := range cases {
		got := ruleIDs(Evaluate(tc.in))
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestConsequenceVersusReflection(t *testing.T) {
	consequence := input("/api/diag?host=127.0.0.1;id", "", "PING 127.0.0.1\nuid=33(www-data) gid=33(www-data) groups=33(www-data)\n", 200)
	got := ruleIDs(Evaluate(consequence))
	if !strings.Contains(got, "http.server_output_disclosure/consequence") || !strings.Contains(got, "http.command_injection/attempt") {
		t.Fatalf("consequence: %s", got)
	}
	msg := "uid=0(root) gid=0(root)"
	reflection := input("/api/echo?msg="+url.QueryEscape(msg), "", msg, 200)
	got = ruleIDs(Evaluate(reflection))
	if strings.Contains(got, "consequence") || !strings.Contains(got, "http.reflected_output_marker/reflection") {
		t.Fatalf("reflection misclassified: %s", got)
	}
	// Sentry-generated responses are never evidence of an upstream effect.
	sentry := input("/x", "", "uid=0(root) gid=0(root)", 403)
	sentry.Origin = contract.OriginSentry
	if fs := Evaluate(sentry); len(fs) != 0 {
		t.Fatalf("sentry response produced %s", ruleIDs(fs))
	}
	passwd := input("/download?file=..%2F..%2Fetc%2Fpasswd", "", "root:x:0:0:root:/root:/bin/sh\n", 200)
	if got := ruleIDs(Evaluate(passwd)); !strings.Contains(got, "http.server_output_disclosure/consequence") || !strings.Contains(got, "http.path_traversal") {
		t.Fatalf("passwd disclosure: %s", got)
	}
}

func TestFactsDoNotDiscloseValues(t *testing.T) {
	in := input("/api/diag?host=SECRETVALUE%3Bid&token=abc", "", "", 200)
	in.QueryHandles = map[string]string{"host": "mh_aaaaaaaaaaaaaaaaaaaaaaaaaa"}
	for _, f := range Evaluate(in) {
		for _, fact := range f.Facts {
			if strings.Contains(fact.Value, "SECRET") || strings.Contains(fact.Value, ";id") {
				t.Fatalf("fact discloses request content: %+v", fact)
			}
			if v := contract.ValidateDocument(fact); len(v) > 0 {
				t.Fatalf("fact %+v violates schema: %v", fact, v)
			}
		}
	}
}

func FuzzEvaluate(f *testing.F) {
	for _, seed := range []string{"/", "/a?b=c", "/..%2f", "/x?q=';--", "/%zz"} {
		f.Add(seed, "body", "uid=1(a) gid=1(a)")
	}
	f.Fuzz(func(t *testing.T, uri, req, resp string) {
		if !strings.HasPrefix(uri, "/") {
			uri = "/" + uri
		}
		for _, finding := range Evaluate(input(uri, req, resp, 200)) {
			for _, fact := range finding.Facts {
				if v := contract.ValidateDocument(fact); len(v) > 0 {
					t.Fatalf("fact %+v violates schema: %v", fact, v)
				}
			}
		}
	})
}
