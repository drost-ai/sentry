package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseGatePolicy(t *testing.T) {
	gates, err := read(filepath.Join("..", "..", "docs", "release-gates.md"))
	if err != nil {
		t.Fatal(err)
	}
	if len(gates) != len(requiredGates) {
		t.Fatalf("read %d gates, want %d", len(gates), len(requiredGates))
	}
}

func TestGateTableRequiresVersionAndEveryGate(t *testing.T) {
	preamble := marker + " " + policyVersion + " -->\n" + tableHeader + "\n" + tableRule + "\n"
	var rows []string
	for i := 1; i <= 11; i++ {
		rows = append(rows, fmt.Sprintf("| G-%02d | decision | owner | satisfied | evidence |\n", i))
	}
	all := strings.Join(rows, "")
	test := func(t *testing.T, doc string, wantError string) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "gates.md")
		if err := os.WriteFile(p, []byte(doc), 0644); err != nil {
			t.Fatal(err)
		}
		gates, err := read(p)
		if wantError != "" {
			if err == nil || !strings.Contains(err.Error(), wantError) {
				t.Fatalf("want %q, got %v", wantError, err)
			}
		} else if err != nil || len(gates) != len(rows) {
			t.Fatalf("valid ledger: gates=%+v err=%v", gates, err)
		}
	}
	test(t, preamble+all, "")
	test(t, preamble+strings.Replace(all, "satisfied", "open", 1), "")
	for _, row := range rows {
		id := strings.Fields(row)[1]
		t.Run("missing "+id, func(t *testing.T) {
			test(t, preamble+strings.Replace(all, row, "", 1), "missing required gates: "+id)
		})
	}
	for _, tt := range []struct{ name, doc, error string }{
		{"version", strings.Replace(preamble, policyVersion, "v99", 1) + all, "policy v1 marker"},
		{"unknown", preamble + strings.Replace(all, "G-01", "G-51", 1), "unknown release gate"},
		{"typo", preamble + strings.Replace(all, "G-01", "G-O1", 1), "unknown release gate"},
		{"duplicate", preamble + all + rows[0], "appears twice"},
		{"status", preamble + strings.Replace(all, "satisfied", "done", 1), "has status"},
		{"row schema", preamble + strings.Replace(all, "owner | ", "", 1), "4 cells"},
		{"header schema", strings.Replace(preamble, "Status", "State", 1) + all, "missing release gate"},
	} {
		t.Run(tt.name, func(t *testing.T) { test(t, tt.doc, tt.error) })
	}
}
