package architecture

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// E04 CP-12 (E04-A31): the workflows' trust structure, checked without
// running them. Actions are pinned by commit; pull requests run with a
// read-only token and no secrets; the release workflow starts only by hand,
// keeps secrets and write permissions in protected environments, publishes
// only with the explicit input, and never interpolates inputs into shell.

func readWorkflow(t *testing.T, name string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(string(data), "\n")
}

func indent(l string) int { return len(l) - len(strings.TrimLeft(l, " ")) }

// jobs splits the jobs: section into job name -> lines.
func jobs(lines []string) map[string][]string {
	out := map[string][]string{}
	in, cur := false, ""
	for _, l := range lines {
		switch {
		case l == "jobs:":
			in = true
		case in && indent(l) == 2 && strings.HasSuffix(strings.TrimSpace(l), ":") && !strings.HasPrefix(strings.TrimSpace(l), "#"):
			cur = strings.TrimSuffix(strings.TrimSpace(l), ":")
		case in && cur != "":
			out[cur] = append(out[cur], l)
		}
	}
	return out
}

var pinned = regexp.MustCompile(`^\s*-?\s*uses: [a-z0-9-]+/[a-z0-9._/-]+@[0-9a-f]{40} # v[0-9]+\.[0-9]+\.[0-9]+$`)

func commonChecks(name string, lines []string) []string {
	var errs []string
	errorf := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	for i, l := range lines {
		s := strings.TrimSpace(l)
		if strings.Contains(s, "uses:") && !pinned.MatchString(l) {
			errorf("%s:%d: action not pinned by commit with its version: %s", name, i+1, s)
		}
		for _, bad := range []string{"pull_request_target", "workflow_run", "issue_comment", "curl ", "wget ", "| sh", "| bash"} {
			if strings.Contains(s, bad) && !strings.HasPrefix(s, "#") {
				errorf("%s:%d: %q is not allowed", name, i+1, bad)
			}
		}
		if strings.Contains(s, "actions/checkout@") {
			ok := false
			for _, n := range lines[i+1 : min(i+4, len(lines))] {
				ok = ok || strings.TrimSpace(n) == "persist-credentials: false"
			}
			if !ok {
				errorf("%s:%d: checkout must set persist-credentials: false", name, i+1)
			}
		}
	}
	// No expression inside a shell script: inputs reach run steps only
	// through env.
	runIndent := -1
	for i, l := range lines {
		s := strings.TrimSpace(l)
		if runIndent >= 0 && s != "" && indent(l) <= runIndent {
			runIndent = -1
		}
		if strings.HasPrefix(s, "run:") || strings.HasPrefix(s, "- run:") {
			if strings.Contains(s, "${{") {
				errorf("%s:%d: expression in a run step", name, i+1)
			}
			if strings.HasSuffix(s, "|") {
				runIndent = indent(l)
			}
			continue
		}
		if runIndent >= 0 && strings.Contains(s, "${{") {
			errorf("%s:%d: expression in a run script", name, i+1)
		}
	}
	return errs
}

func ciChecks(lines []string) []string {
	errs := commonChecks("ci.yml", lines)
	errorf := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	text := strings.Join(lines, "\n")
	if !strings.Contains(text, "\npermissions:\n  contents: read\n") {
		errorf("ci.yml must set top-level permissions to contents: read")
	}
	for _, bad := range []string{"secrets.", "id-token", "attestations:", "contents: write", "environment:", "-class official", "packages: write"} {
		if strings.Contains(text, bad) {
			errorf("ci.yml must not contain %q (pull requests run it)", bad)
		}
	}
	for job, body := range jobs(lines) {
		if !strings.Contains(strings.Join(body, "\n"), "timeout-minutes:") {
			errorf("ci.yml job %s has no timeout", job)
		}
	}
	return errs
}

func releaseChecks(lines []string) []string {
	errs := commonChecks("release.yml", lines)
	errorf := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	text := strings.Join(lines, "\n")
	// Triggers: workflow_dispatch only.
	on := false
	for _, l := range lines {
		if l == "on:" {
			on = true
			continue
		}
		if on && indent(l) == 0 && strings.TrimSpace(l) != "" {
			break
		}
		if on && indent(l) == 2 && strings.TrimSpace(l) != "workflow_dispatch:" {
			errorf("release.yml trigger %q: only workflow_dispatch is allowed", strings.TrimSpace(l))
		}
	}
	if !strings.Contains(text, "\npermissions: {}\n") {
		errorf("release.yml must default to no permissions")
	}
	js := jobs(lines)
	for _, name := range []string{"qualify", "build", "gates", "publish"} {
		if js[name] == nil {
			errorf("release.yml has no %s job", name)
			return errs
		}
	}
	for job, body := range js {
		b := strings.Join(body, "\n")
		if strings.Contains(b, "secrets.") && !strings.Contains(b, "environment: release-build") {
			errorf("release.yml job %s uses secrets outside the protected release-build environment", job)
		}
		if (strings.Contains(b, "contents: write") || strings.Contains(b, "gh release")) && (!strings.Contains(b, "environment: release-publication") || !strings.Contains(b, "if: inputs.publish")) {
			errorf("release.yml job %s can publish without the release-publication environment and the publish input", job)
		}
		if strings.Contains(b, "id-token: write") && !strings.Contains(b, "environment: release-build") {
			errorf("release.yml job %s mints identity tokens outside release-build", job)
		}
	}
	if !strings.Contains(strings.Join(js["qualify"], "\n"), "if: github.ref == 'refs/heads/main'") {
		errorf("release.yml qualify must run only on main")
	}
	if !strings.Contains(strings.Join(js["gates"], "\n"), "make release-gates") || !strings.Contains(strings.Join(js["publish"], "\n"), "needs: [build, gates]") {
		errorf("publication must wait for the release gates")
	}
	return errs
}

func TestWorkflowsKeepTheirTrustStructure(t *testing.T) {
	ci, rel := readWorkflow(t, "ci.yml"), readWorkflow(t, "release.yml")
	if errs := ciChecks(ci); len(errs) > 0 {
		t.Errorf("ci.yml: %v", errs)
	}
	if errs := releaseChecks(rel); len(errs) > 0 {
		t.Errorf("release.yml: %v", errs)
	}
	// Negative controls: each weakening is caught.
	mutate := func(lines []string, old, new string) []string {
		out := strings.Split(strings.Replace(strings.Join(lines, "\n"), old, new, 1), "\n")
		if strings.Join(out, "\n") == strings.Join(lines, "\n") {
			t.Fatalf("mutation %q did not apply", old)
		}
		return out
	}
	for name, lines := range map[string][]string{
		"unpinned action":     mutate(ci, "actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e # v7.0.0", "actions/setup-go@v7"),
		"pull_request_target": mutate(ci, "  pull_request:", "  pull_request_target:"),
		"secret in ci":        mutate(ci, "      - run: make race", "      - run: make race\n        env:\n          K: ${{ secrets.KEY }}"),
		"credentials kept":    mutate(ci, "persist-credentials: false\n          fetch-depth: 0", "fetch-depth: 0"),
	} {
		if len(ciChecks(lines)) == 0 {
			t.Errorf("ci.yml with %s passed", name)
		}
	}
	for name, lines := range map[string][]string{
		"push trigger":          mutate(rel, "  workflow_dispatch:", "  push:\n  workflow_dispatch:"),
		"input in shell":        mutate(rel, `printf '%s' "$VERSION" | grep`, `printf '%s' "${{ inputs.version }}" | grep`),
		"publish without input": mutate(rel, "    if: inputs.publish\n", ""),
		"secrets outside env":   mutate(rel, "    environment: release-build\n", ""),
		"publish without gates": mutate(rel, "needs: [build, gates]", "needs: [build]"),
	} {
		if len(releaseChecks(lines)) == 0 {
			t.Errorf("release.yml with %s passed", name)
		}
	}
}
