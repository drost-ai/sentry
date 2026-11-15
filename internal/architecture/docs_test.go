package architecture

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	mdLink    = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	mdHeading = regexp.MustCompile(`^#{1,6}\s+(.*)$`)
	slugDrop  = regexp.MustCompile("[^a-z0-9 _-]")
)

// slug is GitHub's heading anchor: lower case, punctuation dropped,
// spaces to dashes.
func slug(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.NewReplacer("`", "", "*", "").Replace(h)
	h = slugDrop.ReplaceAllString(h, "")
	return strings.ReplaceAll(h, " ", "-")
}

func anchors(t *testing.T, path string) map[string]bool {
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	fence := false
	for _, l := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(l, "```") {
			fence = !fence
			continue
		}
		if m := mdHeading.FindStringSubmatch(l); m != nil && !fence {
			s := slug(m[1])
			for i := 1; out[s]; i++ {
				s = slug(m[1]) + "-" + string(rune('0'+i))
			}
			out[s] = true
		}
	}
	return out
}

// E04 CP-13 (E04-A34): the public documentation a clean clone carries is
// complete: every relative link in a tracked Markdown file names a file
// that exists and, with a #fragment, a heading in it.
func TestDocumentationLinksResolve(t *testing.T) {
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "ls-files", "*.md").Output()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, f := range strings.Fields(string(out)) {
		src := filepath.Join(root, f)
		data, err := os.ReadFile(src)
		if err != nil {
			continue
		}
		fence := false
		for n, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "```") {
				fence = !fence
			}
			if fence {
				continue
			}
			for _, m := range mdLink.FindAllStringSubmatch(line, -1) {
				link := m[1]
				if strings.Contains(link, "://") || strings.HasPrefix(link, "mailto:") {
					continue
				}
				file, frag, _ := strings.Cut(link, "#")
				target := src
				if file != "" {
					target = filepath.Join(filepath.Dir(src), file)
				}
				info, err := os.Stat(target)
				if err != nil {
					t.Errorf("%s:%d: link %s: %v", f, n+1, link, err)
					continue
				}
				checked++
				if frag != "" && !info.IsDir() && strings.HasSuffix(target, ".md") && !anchors(t, target)[frag] {
					t.Errorf("%s:%d: link %s: no heading for #%s", f, n+1, link, frag)
				}
			}
		}
	}
	if checked < 50 {
		t.Fatalf("only %d links checked", checked)
	}
}

// The CLI archive ships these tracked trees (scripts/release
// publicDocPaths) and LICENSING.md. Their links must resolve inside the
// bundle, except references to source trees, which only a repository
// clone has and which an installation never needs.
var bundledDocPaths = []string{"docs", "api", "schemas", "examples/customer-apps", "deploy/sensor", "deploy/reference", "deploy/dependencies/collector-tetragon-v1.7.1.json", "clients/python"}

func TestBundledDocumentationIsSelfContained(t *testing.T) {
	root := repoRoot(t)
	out, err := exec.Command("git", append([]string{"-C", root, "ls-files", "--"}, bundledDocPaths...)...).Output()
	if err != nil {
		t.Fatal(err)
	}
	bundle := map[string]bool{"LICENSING.md": true}
	files := strings.Fields(string(out))
	for _, f := range files {
		bundle[f] = true
		for d := filepath.Dir(f); d != "."; d = filepath.Dir(d) {
			bundle[d] = true
		}
	}
	source := regexp.MustCompile(`^(internal|cmd|scripts|deploy|clients|tests|experimental|\.github)/|^(go\.mod|experimental)$`)
	for _, f := range files {
		if !strings.HasSuffix(f, ".md") {
			continue
		}
		data, _ := os.ReadFile(filepath.Join(root, f))
		for _, m := range mdLink.FindAllStringSubmatch(string(data), -1) {
			link, _, _ := strings.Cut(m[1], "#")
			if link == "" || strings.Contains(link, "://") || strings.HasPrefix(link, "mailto:") {
				continue
			}
			target := filepath.Clean(filepath.Join(filepath.Dir(f), link))
			if !bundle[target] && !source.MatchString(target) {
				t.Errorf("%s links %s, which the CLI archive does not carry", f, m[1])
			}
		}
	}
	if len(files) < 100 {
		t.Fatalf("only %d bundled files", len(files))
	}
	// scripts/release ships exactly these trees.
	src, _ := os.ReadFile(filepath.Join(root, "scripts", "release", "main.go"))
	want := `var publicDocPaths = []string{"` + strings.Join(bundledDocPaths, `", "`) + `"}`
	if !strings.Contains(string(src), want) {
		t.Fatalf("scripts/release/main.go must declare %s", want)
	}
}
