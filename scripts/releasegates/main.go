// Command releasegates reads the release gate table (docs/release-gates.md)
// and fails while any gate is open. The hosted release workflow runs it
// before publication; it is a developer and CI tool, not shipped.
//
//	go run ./scripts/releasegates docs/release-gates.md
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

const (
	tableHeader = "| Gate | Decision or evidence required | Owner | Status | Evidence |"
	tableRule   = "| --- | --- | --- | --- | --- |"
	marker      = "<!-- release-gate-policy:"
)

type gate struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	What   string `json:"decision"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: releasegates docs/release-gates.md")
		os.Exit(2)
	}
	gates, err := read(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "releasegates:", err)
		os.Exit(2)
	}
	var open []string
	for _, g := range gates {
		if g.Status != "satisfied" {
			open = append(open, g.ID)
		}
	}
	out, _ := json.MarshalIndent(map[string]any{"policy": policyVersion, "gates": gates, "open": open}, "", "  ")
	fmt.Println(string(out))
	if len(open) > 0 {
		fmt.Fprintf(os.Stderr, "releasegates: %d gate(s) open: %s; no publication\n", len(open), strings.Join(open, ", "))
		os.Exit(1)
	}
}

// read validates the ledger schema and every mandatory gate before its
// evidence status is used for the publication decision.
func read(path string) ([]gate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []gate
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	version, header, inTable := false, false, false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, marker) {
			if version || line != marker+" "+policyVersion+" -->" {
				return nil, fmt.Errorf("expected exactly one release gate policy %s marker", policyVersion)
			}
			version = true
		}
		if line == tableHeader {
			if !version || header || !sc.Scan() || strings.TrimSpace(sc.Text()) != tableRule {
				return nil, fmt.Errorf("unexpected release gate table schema")
			}
			header, inTable = true, true
			continue
		}
		if !inTable {
			continue
		}
		if !strings.HasPrefix(line, "|") {
			inTable = false
			continue
		}
		if !strings.HasSuffix(line, "|") {
			return nil, fmt.Errorf("gate row lacks closing separator: %s", line)
		}
		cells := strings.Split(line[1:len(line)-1], "|")
		if len(cells) != 5 {
			return nil, fmt.Errorf("gate row has %d cells, want 5: %s", len(cells), line)
		}
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
			if cells[i] == "" {
				return nil, fmt.Errorf("empty field in gate row: %s", line)
			}
		}
		g := gate{ID: cells[0], What: cells[1], Status: cells[3]}
		if _, ok := requiredGates[g.ID]; !ok {
			return nil, fmt.Errorf("unknown release gate %q for policy %s", g.ID, policyVersion)
		}
		if g.Status != "open" && g.Status != "satisfied" {
			return nil, fmt.Errorf("gate %s has status %q (open or satisfied)", g.ID, g.Status)
		}
		if seen[g.ID] {
			return nil, fmt.Errorf("gate %s appears twice", g.ID)
		}
		seen[g.ID] = true
		out = append(out, g)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if !version || !header {
		return nil, fmt.Errorf("missing release gate policy %s marker or table", policyVersion)
	}
	var missing []string
	for id := range requiredGates {
		if !seen[id] {
			missing = append(missing, id)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		return nil, fmt.Errorf("missing required gates: %s", strings.Join(missing, ", "))
	}
	return out, nil
}
