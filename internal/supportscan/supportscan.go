// Package supportscan checks support material for secrets before it leaves
// the host (E04 CP-08). It scans files, directories and the entries of
// .tar.gz archives for seeded secret values (the installation's actual
// tokens, keys, passwords and connection strings, in raw and common
// encoded forms) and for key and token formats. A root that does not exist
// is an error, never an empty pass.
package supportscan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Seed is a secret value whose presence is a finding. Name identifies it
// in reports; the value never appears in a finding.
type Seed struct {
	Name  string
	Value []byte
}

// Finding is one match.
type Finding struct {
	Path string `json:"path"`
	What string `json:"what"`
}

// Patterns are formats that must never appear in support material.
var Patterns = map[string]*regexp.Regexp{
	"pem-private-key":       regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
	"sentry-token":          regexp.MustCompile(`sst_[a-z]+_[A-Za-z0-9_-]{40,}`),
	"restoration-token":     regexp.MustCompile(`dse[arc]2\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}`),
	"signing-key-seed":      regexp.MustCompile(`"seed"\s*:\s*"[A-Za-z0-9+/=]{40,}"`),
	"postgres-dsn-password": regexp.MustCompile(`password=[^\s"']{8,}`),
	"bearer-header":         regexp.MustCompile(`(?i)authorization:\s*bearer\s+[A-Za-z0-9._~+/=-]{16,}`),
}

// minSeedLen ignores values too short to be meaningful secrets.
const minSeedLen = 12

type matcher struct {
	needles map[string][]byte
}

func newMatcher(seeds []Seed) *matcher {
	m := &matcher{needles: map[string][]byte{}}
	for _, s := range seeds {
		v := bytes.TrimSpace(s.Value)
		if len(v) < minSeedLen {
			continue
		}
		m.needles[s.Name] = v
		m.needles[s.Name+" (base64)"] = []byte(base64.StdEncoding.EncodeToString(v))
		m.needles[s.Name+" (base64url)"] = []byte(base64.RawURLEncoding.EncodeToString(v))
		m.needles[s.Name+" (hex)"] = []byte(hex.EncodeToString(v))
		// A PEM key also leaks line by line (its base64 body lines).
		if !bytes.Contains(v, []byte("-----BEGIN")) {
			continue
		}
		for i, line := range bytes.Split(v, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if len(line) >= 32 && !bytes.HasPrefix(line, []byte("-----")) {
				m.needles[fmt.Sprintf("%s (line %d)", s.Name, i+1)] = line
			}
		}
	}
	return m
}

func (m *matcher) scan(path string, data []byte) []Finding {
	var out []Finding
	for name, n := range m.needles {
		if bytes.Contains(data, n) {
			out = append(out, Finding{Path: path, What: "seeded secret " + name})
		}
	}
	for name, re := range Patterns {
		if re.Match(data) {
			out = append(out, Finding{Path: path, What: "pattern " + name})
		}
	}
	return out
}

// Scan scans every root (a file, a directory or a .tar.gz archive) and
// returns the findings sorted by path. A missing root is an error.
func Scan(roots []string, seeds []Seed) ([]Finding, error) {
	if len(roots) == 0 {
		return nil, errors.New("no scan root given")
	}
	m := newMatcher(seeds)
	var findings []Finding
	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil {
			return nil, fmt.Errorf("scan root %s: %w", root, err)
		}
		if !info.IsDir() {
			f, err := scanFile(m, root)
			if err != nil {
				return nil, err
			}
			findings = append(findings, f...)
			continue
		}
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			f, err := scanFile(m, path)
			findings = append(findings, f...)
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Path+findings[i].What < findings[j].Path+findings[j].What })
	return findings, nil
}

func scanFile(m *matcher, path string) ([]Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	findings := m.scan(path, data)
	if strings.HasSuffix(path, ".tar.gz") || strings.HasSuffix(path, ".tgz") {
		f, err := scanTarGz(m, path, data)
		if err != nil {
			return nil, err
		}
		findings = append(findings, f...)
	}
	return findings, nil
}

func scanTarGz(m *matcher, path string, data []byte) ([]Finding, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	tr := tar.NewReader(gz)
	var out []Finding
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		entry, err := io.ReadAll(io.LimitReader(tr, 256<<20))
		if err != nil {
			return nil, err
		}
		out = append(out, m.scan(path+"!"+h.Name, entry)...)
	}
}

// SeedsFromDir reads every regular file under dir as a seed (the
// installation's secret material), named by its path relative to dir.
func SeedsFromDir(dir string) ([]Seed, error) {
	var seeds []Seed
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		seeds = append(seeds, Seed{Name: rel, Value: data})
		return nil
	})
	return seeds, err
}
