package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/drost-ai/sentry/internal/release"
)

// sourceNotice pins a notice embedded in a reviewed upstream source file.
// FirstLine and LastLine are inclusive, one-based source lines.
type sourceNotice struct {
	ID           string `json:"id"`
	Path         string `json:"path"`
	Architecture string `json:"architecture,omitempty"`
	SourceBytes  int64  `json:"source_bytes"`
	SourceSHA256 string `json:"source_sha256"`
	FirstLine    int    `json:"first_line"`
	LastLine     int    `json:"last_line"`
	SHA256       string `json:"sha256"`
}

func concluded(declared, reviewed string) string {
	if reviewed != "" {
		return reviewed
	}
	return declared
}

func appendSourceNotices(files []release.File, dir, destination, arch string, notices []sourceNotice) ([]release.File, error) {
	if len(notices) == 0 {
		return files, nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	terms := make(map[string][]byte)
	references := make(map[string][]string)
	for _, n := range notices {
		if n.Architecture != "" && n.Architecture != "amd64" && n.Architecture != "arm64" {
			return nil, fmt.Errorf("unknown notice architecture %q", n.Architecture)
		}
		if n.Architecture != "" && n.Architecture != arch {
			continue
		}
		if !fs.ValidPath(n.Path) || strings.ContainsAny(n.ID+n.Path, "\\\r\n") || n.ID == "" || n.FirstLine < 1 || n.FirstLine > n.LastLine {
			return nil, fmt.Errorf("invalid source notice %q in %s", n.ID, destination)
		}
		path := filepath.FromSlash(n.Path)
		info, err := root.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || n.SourceBytes <= 0 || info.Size() != n.SourceBytes {
			return nil, fmt.Errorf("unexpected source file for notice %s", n.ID)
		}
		data, err := root.ReadFile(path)
		if err != nil {
			return nil, err
		}
		lines := bytes.SplitAfter(data, []byte{'\n'})
		if len(lines[len(lines)-1]) == 0 {
			lines = lines[:len(lines)-1]
		}
		if sha(data) != n.SourceSHA256 || n.LastLine > len(lines) {
			return nil, fmt.Errorf("source of notice %s differs from review", n.ID)
		}
		excerpt := bytes.Join(lines[n.FirstLine-1:n.LastLine], nil)
		if sha(excerpt) != n.SHA256 {
			return nil, fmt.Errorf("source excerpt for notice %s differs from review", n.ID)
		}
		terms[n.SHA256] = excerpt
		ref := fmt.Sprintf("%s:%d-%d (%s)", n.Path, n.FirstLine, n.LastLine, n.ID)
		references[n.SHA256] = append(references[n.SHA256], ref)
	}
	if len(terms) == 0 {
		return files, nil
	}
	var digests []string
	for digest := range terms {
		digests = append(digests, digest)
	}
	sort.Strings(digests)
	var output bytes.Buffer
	output.WriteString("Selected third-party source notices\n\n")
	for _, digest := range digests {
		sort.Strings(references[digest])
		for _, ref := range references[digest] {
			fmt.Fprintln(&output, ref)
		}
		output.Write(terms[digest])
		output.WriteByte('\n')
	}
	name := destination + "/third-party-source-notices.txt"
	return append(files, release.File{Path: name, Mode: 0o644, Data: output.Bytes()}), nil
}
