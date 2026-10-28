package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGateTable(t *testing.T) {
	gates, err := read(filepath.Join("..", "..", "docs", "release-gates.md"))
	if err != nil {
		t.Fatal(err)
	}
	if len(gates) < 9 {
		t.Fatalf("%d gates", len(gates))
	}
	dir := t.TempDir()
	for name, doc := range map[string]string{
		"unknown status": "| G-01 | x | y | done | z |\n",
		"repeated":       "| G-01 | x | y | open | z |\n| G-01 | x | y | open | z |\n",
		"no gates":       "# nothing\n",
	} {
		p := filepath.Join(dir, "g.md")
		os.WriteFile(p, []byte(doc), 0o644)
		if _, err := read(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
