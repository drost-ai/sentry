// Command exclusions is the source, history and artifact exclusion gate
// (E04 CP-12): it fails when planning material, raw installation state,
// secrets or key material, or AI-provider code are tracked now, were ever
// added in the history, or appear in a release's artifacts. It prints what
// matched (paths and kinds, never the matched text) and exits non-zero on
// any finding not in the reviewed allowlist.
//
//	go run ./scripts/exclusions [-tree] [-history] [-release DIR] [-allow deploy/exclusions/allow.json]
//
// It is a developer and CI tool: not linked into any shipped binary.
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// pathRules are paths that must never be tracked or shipped.
var pathRules = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"planning material", regexp.MustCompile(`(^|/)product-planning(/|$)`)},
	{"agent workspace", regexp.MustCompile(`(^|/)\.claude(/|$)|(^|/)\.agentic-memory`)},
	{"raw installation state", regexp.MustCompile(`(^|/)\.state(-[a-z]+)?(/|$)|(^|/)\.sentry-local(/|$)|(^|/)qualification-runs(/|$)|\.checkpoints\.json$|(^|/)frontdoor-state(/|$)|(^|/)(platform|gateway)-state(/|$)`)},
	{"catalog or spool file", regexp.MustCompile(`\.(db|bbolt|spool|sealed)$`)},
	{"credential or key file", regexp.MustCompile(`\.(token|key|pending)$|(^|/)secrets(/|$)`)},
	// Private agent and challenge code of the predecessor repository
	// (docs/provenance.md): never part of the platform.
	{"private agent or challenge code", regexp.MustCompile(`(^|/)(defender-agent|defender-console|agent-core|challengegroundtruth|investigator)(/|$)`)},
	// Internal engineering qualification logs and benchmark harnesses.
	{"internal qualification log", regexp.MustCompile(`(^|/)docs/qualification(/|$)|(^|/)formal/[^/]+/(qualification|cost-gates|installer-regressions|runs)(/|$)|(^|/)tests/e05(/|$)`)},
}

// contentRules are content that must never be tracked or shipped.
var contentRules = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"private key PEM", regexp.MustCompile(`-----BEGIN ([A-Z0-9]+ )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n:-]{40}`)},
	{"Sentry bearer token", regexp.MustCompile(`\bsst_(adm|prd|exe|rdr|dfn)_[A-Za-z0-9_-]{40,}`)},
	{"AWS access key id", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"Drost local key file", regexp.MustCompile(`"format"\s*:\s*"drost\.sentry\.local-key\.v1"[^}]*"key"\s*:\s*"[A-Za-z0-9+/=]{20,}`)},
	{"Drost signing key file", regexp.MustCompile(`"format"\s*:\s*"drost\.sentry\.signing-key\.v1"[^}]*"(seed|private_key)"\s*:\s*"[A-Za-z0-9+/=]{20,}`)},
	{"DSN with a password", regexp.MustCompile(`postgres(ql)?://[^:/@\s"']+:[^@\s"']{6,}@`)},
	{"predecessor module import", regexp.MustCompile(`"github\.com/drost-platform/security-gateway/`)},
	{"developer local path", regexp.MustCompile(`/Users/[A-Za-z0-9._-]+/`)},
	{"internal host path", regexp.MustCompile(`/srv/(drost-[A-Za-z0-9._-]+|sentry-q01)`)},
	{"internal VPS IP", regexp.MustCompile(`178\.105\.[0-9]{1,3}\.[0-9]{1,3}`)},
	{"internal target or domain", regexp.MustCompile(`(?i)\b(private[k]ind|get[s]napster|white[r]abbit|drost-a-[c]ore|m[i]gel)\b`)},
}

// aiModules are model/provider SDKs and agent frameworks Sentry never
// links (no AI in the platform; agents connect through the public API).
var aiModules = regexp.MustCompile(`(?i)(anthropic|openai|langchain|llamaindex|google\.golang\.org/genai|generative-ai|sashabaranov|ollama|mistral|cohere|huggingface|bedrockruntime)`)

type finding struct {
	Where string `json:"where"`
	Path  string `json:"path"`
	Kind  string `json:"kind"`
}

type allowEntry struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
}

func main() {
	tree := flag.Bool("tree", false, "check the tracked files")
	history := flag.Bool("history", false, "check every commit reachable from any ref")
	releaseDir := flag.String("release", "", "check a release directory's artifacts and documents")
	allowFile := flag.String("allow", "deploy/exclusions/allow.json", "reviewed allowlist")
	flag.Parse()
	if !*tree && !*history && *releaseDir == "" {
		fmt.Fprintln(os.Stderr, "usage: exclusions [-tree] [-history] [-release DIR] [-allow FILE]")
		os.Exit(2)
	}
	allow, err := loadAllow(*allowFile)
	if err != nil {
		fail(err)
	}
	var found []finding
	report := map[string]any{}
	if *tree {
		f, n, err := checkTree()
		if err != nil {
			fail(err)
		}
		found = append(found, f...)
		report["tracked_files"] = n
	}
	if *history {
		f, n, err := checkHistory()
		if err != nil {
			fail(err)
		}
		found = append(found, f...)
		report["commits"] = n
	}
	if *releaseDir != "" {
		f, n, err := checkRelease(*releaseDir)
		if err != nil {
			fail(err)
		}
		found = append(found, f...)
		report["release_members"] = n
	}
	var hits, allowed []finding
	for _, f := range found {
		if allow[f.Path+"\x00"+f.Kind] {
			allowed = append(allowed, f)
		} else {
			hits = append(hits, f)
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].Where+hits[i].Path < hits[j].Where+hits[j].Path })
	report["findings"], report["allowed"] = nonNil(hits), nonNil(allowed)
	out, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println(string(out))
	if len(hits) > 0 {
		fmt.Fprintf(os.Stderr, "exclusions: %d finding(s)\n", len(hits))
		os.Exit(1)
	}
}

func nonNil(f []finding) []finding {
	if f == nil {
		return []finding{}
	}
	return f
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "exclusions:", err)
	os.Exit(2)
}

func loadAllow(path string) (map[string]bool, error) {
	out := map[string]bool{}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	var doc struct {
		Format string       `json:"format"`
		Allow  []allowEntry `json:"allow"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil || doc.Format != "drost.sentry.exclusion-allowlist.v1" {
		return nil, fmt.Errorf("%s: not a drost.sentry.exclusion-allowlist.v1 document (%v)", path, err)
	}
	for _, a := range doc.Allow {
		if a.Reason == "" {
			return nil, fmt.Errorf("%s: allowlist entry %s has no reason", path, a.Path)
		}
		out[a.Path+"\x00"+a.Kind] = true
	}
	return out, nil
}

func git(args ...string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func pathFindings(where, path string) []finding {
	var out []finding
	for _, r := range pathRules {
		if r.re.MatchString(path) {
			out = append(out, finding{where, path, r.kind})
		}
	}
	return out
}

func contentFindings(where, path string, data []byte) []finding {
	var out []finding
	for _, r := range contentRules {
		if r.re.Match(data) {
			out = append(out, finding{where, path, r.kind})
		}
	}
	return out
}

// checkTree scans the tracked files' paths and contents and go.mod.
func checkTree() ([]finding, int, error) {
	list, err := git("ls-files", "-z")
	if err != nil {
		return nil, 0, err
	}
	var out []finding
	files := strings.Split(strings.TrimRight(string(list), "\x00"), "\x00")
	for _, f := range files {
		out = append(out, pathFindings("tree", f)...)
		data, err := os.ReadFile(f)
		if err != nil {
			continue // deleted in the working tree
		}
		out = append(out, contentFindings("tree", f, data)...)
		if isExecutable(data) {
			out = append(out, finding{"tree", f, "compiled executable"})
		}
		if f == "go.mod" || f == "go.sum" {
			for _, line := range strings.Split(string(data), "\n") {
				if fields := strings.Fields(line); len(fields) > 0 && aiModules.MatchString(fields[0]) {
					out = append(out, finding{"tree", f, "AI provider or agent framework module"})
				}
			}
		}
	}
	return out, len(files), nil
}

// checkHistory scans every commit: paths ever added and secret-like
// content in added lines.
func checkHistory() ([]finding, int, error) {
	revs, err := git("rev-list", "--all")
	if err != nil {
		return nil, 0, err
	}
	commits := len(strings.Fields(string(revs)))
	names, err := git("log", "--all", "--diff-filter=A", "--name-only", "--format=")
	if err != nil {
		return nil, 0, err
	}
	seen := map[string]bool{}
	var out []finding
	for _, p := range strings.Split(string(names), "\n") {
		if p = strings.TrimSpace(p); p != "" && !seen[p] {
			seen[p] = true
			out = append(out, pathFindings("history", p)...)
		}
	}
	// Added lines of every commit, attributed to their file.
	cmd := exec.Command("git", "log", "--all", "-p", "--no-color", "--no-ext-diff", "--unified=0", "--format=commit %H")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, 0, err
	}
	if err := cmd.Start(); err != nil {
		return nil, 0, err
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	file := ""
	var added bytes.Buffer
	reported := map[string]bool{}
	flush := func() {
		if file != "" && added.Len() > 0 {
			for _, f := range contentFindings("history", file, added.Bytes()) {
				if !reported[f.Path+f.Kind] {
					reported[f.Path+f.Kind] = true
					out = append(out, f)
				}
			}
		}
		added.Reset()
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "commit "), strings.HasPrefix(line, "diff --git "):
			flush()
			file = ""
		case strings.HasPrefix(line, "+++ b/"):
			file = strings.TrimPrefix(line, "+++ b/")
		case strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++"):
			added.WriteString(line[1:])
			added.WriteByte('\n')
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return nil, 0, err
	}
	if err := cmd.Wait(); err != nil {
		return nil, 0, err
	}
	return out, commits, nil
}

// checkRelease scans every file of a release directory and every member
// of its archives, descending into image layers.
func checkRelease(dir string) ([]finding, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0, err
	}
	var out []finding
	n := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		path := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, 0, err
		}
		n++
		out = append(out, contentFindings("release", e.Name(), data)...)
		if strings.HasSuffix(e.Name(), ".tar") || strings.HasSuffix(e.Name(), ".tar.gz") || strings.HasSuffix(e.Name(), ".tgz") {
			f, m, err := scanArchive(e.Name(), data, 0)
			if err != nil {
				return nil, 0, fmt.Errorf("%s: %w", e.Name(), err)
			}
			out = append(out, f...)
			n += m
		}
	}
	return out, n, nil
}

func scanArchive(name string, data []byte, depth int) ([]finding, int, error) {
	if depth > 3 {
		return nil, 0, errors.New("archives nested too deeply")
	}
	if len(data) > 2 && data[0] == 0x1f && data[1] == 0x8b {
		expanded, err := expandGzip(data)
		if err != nil {
			return nil, 0, err
		}
		data = expanded
	}
	tr := tar.NewReader(bytes.NewReader(data))
	var out []finding
	n := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, n, nil
		}
		if err != nil {
			return nil, 0, err
		}
		member := name + "!" + h.Name
		out = append(out, pathFindings("release", h.Name)...)
		if h.Typeflag != tar.TypeReg {
			continue
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			return nil, 0, err
		}
		n++
		out = append(out, contentFindings("release", member, body)...)
		// Profiles and compressed logs are gzip streams too. Inspect their
		// expanded content, but only hand actual archives to the tar reader.
		// A corrupt gzip stream or a named archive still fails the scan.
		if len(body) > 2 && body[0] == 0x1f && body[1] == 0x8b {
			body, err = expandGzip(body)
			if err != nil {
				return nil, 0, fmt.Errorf("%s: %w", member, err)
			}
			out = append(out, contentFindings("release", member+"!gzip", body)...)
		}
		if isTar(body) || strings.HasSuffix(h.Name, ".tar") || strings.HasSuffix(h.Name, ".tar.gz") || strings.HasSuffix(h.Name, ".tgz") {
			f, m, err := scanArchive(member, body, depth+1)
			if err != nil {
				return nil, 0, err
			}
			out = append(out, f...)
			n += m
		}
	}
}

func expandGzip(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(zr) // read through EOF to verify the gzip checksum
	closeErr := zr.Close()
	if err != nil {
		return nil, err
	}
	return body, closeErr
}

// isExecutable reports an ELF, Mach-O or PE file: build outputs are never
// tracked (releases are built from source).
func isExecutable(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch {
	case string(b[:4]) == "\x7fELF":
		return true
	case b[0] == 0xcf && b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe, b[0] == 0xce && b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe,
		b[0] == 0xca && b[1] == 0xfe && b[2] == 0xba && b[3] == 0xbe:
		return true
	case b[0] == 'M' && b[1] == 'Z' && len(b) > 0x40:
		return true
	}
	return false
}

// isTar reports whether b starts like an uncompressed tar stream.
// gzip members must be expanded first: gzip does not imply tar.
func isTar(b []byte) bool {
	return len(b) > 262 && string(b[257:262]) == "ustar"
}
