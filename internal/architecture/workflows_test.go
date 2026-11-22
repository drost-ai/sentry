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
	qualify, build, gates, publish := strings.Join(js["qualify"], "\n"), strings.Join(js["build"], "\n"), strings.Join(js["gates"], "\n"), strings.Join(js["publish"], "\n")
	if !strings.Contains(qualify, "if: github.ref == 'refs/heads/main' && !inputs.publish && github.event.repository.visibility == 'private'") ||
		!strings.Contains(build, "needs: qualify") ||
		!strings.Contains(qualify, "RELEASE_CANDIDATE_AUTHORITY_SIG: ${{ vars.RELEASE_CANDIDATE_AUTHORITY_SIG }}") ||
		!strings.Contains(build, "RELEASE_CANDIDATE_AUTHORITY_SIG: ${{ vars.RELEASE_CANDIDATE_AUTHORITY_SIG }}") ||
		!strings.Contains(qualify, "release-decision.py authorize") || strings.Index(qualify, "release-decision.py authorize") > strings.Index(qualify, "make check") ||
		!strings.Contains(build, `release-decision.py authorize --expect-authority "$QUALIFIED_AUTHORITY"`) ||
		strings.Index(build, "release-decision.py authorize") > strings.Index(build, "secrets.RELEASE_SIGNING_KEY") {
		errorf("build and qualification must bind the same independently selected main commit before checking or signing")
	}
	if !strings.Contains(gates, "if: inputs.publish && github.ref == 'refs/heads/main' && github.event.repository.visibility == 'private'") ||
		!strings.Contains(gates, "make release-gates") || strings.Index(gates, "make release-gates") > strings.Index(gates, "actions/download-artifact@") ||
		!strings.Contains(publish, "    needs: gates\n    if: inputs.publish && github.ref == 'refs/heads/main' && github.event.repository.visibility == 'private'") {
		errorf("publication must wait for every gate on the separately reviewed main decision")
	}
	if !strings.Contains(qualify, `scripts/release-eval.sh "$dir" "$VERSION" "$UPGRADE_FROM"`) ||
		!strings.Contains(qualify, `-commit "$CANDIDATE"`) || !strings.Contains(build, `-commit "$CANDIDATE"`) ||
		!strings.Contains(build, `-expect-payload "$QUALIFIED_PAYLOAD"`) ||
		!strings.Contains(build, "QUALIFIED_PAYLOAD: ${{ needs.qualify.outputs.payload_sha256 }}") {
		errorf("protected release must match the reproduced requested inputs and installable payload")
	}
	if !strings.Contains(build, `unset RELEASE_SIGNING_KEY`) || !strings.Contains(build, `trap 'rm -f -- "$key"' EXIT`) {
		errorf("build must limit the signing secret and remove its file on exit")
	}
	if !strings.Contains(build, "gh attestation verify") || strings.Index(build, "gh attestation verify") > strings.Index(build, "actions/upload-artifact@") ||
		!strings.Contains(build, `--source-digest "$CANDIDATE" --deny-self-hosted-runners`) {
		errorf("build must verify original hosted attestations before artifact transfer")
	}
	if !strings.Contains(build, "if: github.event.repository.visibility == 'private'\n        with:") {
		errorf("unpublished protected build artifacts may be transferred only in private repository custody")
	}
	if !strings.Contains(gates, "release-decision.py select") ||
		!strings.Contains(gates, "run-id: ${{ steps.decision.outputs.qualification_run }}") ||
		!strings.Contains(publish, "run-id: ${{ needs.gates.outputs.qualification_run }}") ||
		!strings.Contains(gates, "release-decision.py reopen") || !strings.Contains(publish, "release-decision.py reopen") ||
		strings.Index(publish, "release-decision.py reopen") > strings.Index(publish, "gh release create") ||
		!strings.Contains(publish, `--target "$CANDIDATE" --draft`) {
		errorf("publication must reopen the exact original protected bundle at its payload commit")
	}
	for _, phase := range []string{gates, publish} {
		if strings.Contains(phase, "scripts/release-eval.sh") || strings.Contains(phase, "go run ./scripts/release -") ||
			strings.Contains(phase, "actions/upload-artifact@") {
			errorf("decision jobs may not rebuild, sign or restage a product payload")
		}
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
		"push trigger":             mutate(rel, "  workflow_dispatch:", "  push:\n  workflow_dispatch:"),
		"input in shell":           mutate(rel, `test -n "$RELEASE_SIGNING_KEY"`, `test -n "${{ inputs.version }}"`),
		"publish without input":    mutate(rel, "    needs: gates\n    if: inputs.publish && github.ref == 'refs/heads/main' && github.event.repository.visibility == 'private'\n", "    needs: gates\n"),
		"secrets outside env":      mutate(rel, "    environment: release-build\n", ""),
		"public destination":       mutate(rel, "if: inputs.publish && github.ref == 'refs/heads/main' && github.event.repository.visibility == 'private'", "if: inputs.publish"),
		"publish without gates":    mutate(rel, "needs: gates", "needs: build"),
		"missing gate check":       mutate(rel, "run: make release-gates", "run: 'true'"),
		"wrong version proof":      mutate(rel, `scripts/release-eval.sh "$dir" "$VERSION" "$UPGRADE_FROM"`, `scripts/release-eval.sh "$dir" 0.0.0-qualify`),
		"wrong build authority":    mutate(rel, `--expect-authority "$QUALIFIED_AUTHORITY"`, ""),
		"wrong build commit":       mutate(rel, `-commit "$CANDIDATE"`, `-commit "$GITHUB_SHA"`),
		"no payload parity":        mutate(rel, `-expect-payload "$QUALIFIED_PAYLOAD"`, ""),
		"no attest verify":         mutate(rel, "gh attestation verify", "gh attestation list"),
		"public no-publish upload": mutate(rel, "if: github.event.repository.visibility == 'private'", "if: always()"),
		"no transfer integrity":    mutate(rel, "release-decision.py reopen", "release-decision.py select"),
		"wrong publication target": mutate(rel, `--target "$CANDIDATE" --draft`, `--target "$GITHUB_SHA" --draft`),
		"rebuild from decision":    mutate(rel, "      - run: make release-gates", "      - run: make release-gates\n      - run: go run ./scripts/release -out dist"),
	} {
		if len(releaseChecks(lines)) == 0 {
			t.Errorf("release.yml with %s passed", name)
		}
	}
}
