package main

import (
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestCustomerContentAllowlist(t *testing.T) {
	root := t.TempDir()
	paths := []string{"docs/qualification/synthetic-private.md", "docs/synthetic-private.md",
		"api/examples/synthetic-private.json", "deploy/sensor/synthetic-private.yaml"}
	contents := strings.Split(customerContent, "\n")
	for _, name := range append(contents, paths...) {
		if name == "" || strings.HasPrefix(name, "#") {
			continue
		}
		onDisk := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(onDisk), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(onDisk, []byte(name), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "."}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	files, err := publicDocs(root)
	if err != nil {
		t.Fatal(err)
	}
	members := map[string]bool{}
	for _, file := range files {
		members[file.Path] = true
		if strings.Contains(string(file.Data), "synthetic-private") {
			t.Errorf("unexpected private marker in %s", file.Path)
		}
	}
	for _, name := range []string{"LICENSE", "LICENSING.md", "NOTICE", "docs/customer-installation.md", "docs/customer-evidence.md",
		"api/openapi.json", "schemas/transaction.v1.schema.json", "examples/customer-apps/gitea/compose.yaml",
		"deploy/reference/capacity-4c8g-r1.json", "deploy/sensor/tetragon-values.yaml"} {
		if !members[name] {
			t.Errorf("missing customer file %s", name)
		}
	}
}

func TestCustomerDocsResolveLocalLinks(t *testing.T) {
	root := filepath.Join("..", "..")
	files, err := publicDocs(root)
	if err != nil {
		t.Fatal(err)
	}
	members := map[string]bool{}
	for _, file := range files {
		for name := file.Path; name != "."; name = path.Dir(name) {
			members[name] = true
		}
	}
	link := regexp.MustCompile(`\]\(([^ )]+)\)`)
	for _, file := range files {
		if !strings.HasSuffix(file.Path, ".md") {
			continue
		}
		for _, match := range link.FindAllStringSubmatch(string(file.Data), -1) {
			target, _, _ := strings.Cut(match[1], "#")
			if target == "" || strings.Contains(target, ":") {
				continue
			}
			name := path.Join(path.Dir(file.Path), target)
			if !fs.ValidPath(name) || !members[name] {
				t.Errorf("%s: link %s missing from CLI archive", file.Path, match[1])
			}
		}
	}
}
