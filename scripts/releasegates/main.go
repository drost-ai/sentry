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
	"regexp"
	"strings"
)

var row = regexp.MustCompile(`^\|\s*(G-[0-9]{2})\s*\|`)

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
	out, _ := json.MarshalIndent(map[string]any{"gates": gates, "open": open}, "", "  ")
	fmt.Println(string(out))
	if len(open) > 0 {
		fmt.Fprintf(os.Stderr, "releasegates: %d gate(s) open: %s; no publication\n", len(open), strings.Join(open, ", "))
		os.Exit(1)
	}
}

// read parses the gate rows; a status other than open or satisfied, a
// repeated gate or a table without gates is an error.
func read(path string) ([]gate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []gate
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !row.MatchString(line) {
			continue
		}
		cells := strings.Split(strings.Trim(line, "| "), "|")
		if len(cells) != 5 {
			return nil, fmt.Errorf("gate row has %d cells, want 5: %s", len(cells), line)
		}
		g := gate{ID: strings.TrimSpace(cells[0]), What: strings.TrimSpace(cells[1]), Status: strings.TrimSpace(cells[3])}
		if g.Status != "open" && g.Status != "satisfied" {
			return nil, fmt.Errorf("gate %s has status %q (open or satisfied)", g.ID, g.Status)
		}
		if seen[g.ID] {
			return nil, fmt.Errorf("gate %s appears twice", g.ID)
		}
		seen[g.ID] = true
		out = append(out, g)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s lists no gates", path)
	}
	return out, sc.Err()
}
