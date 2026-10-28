package release

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func FuzzCheckProvenance(f *testing.F) {
	m := &Manifest{Version: "0.4.0-test.1", Source: Source{Repository: "github.com/drost-ai/sentry", Commit: strings.Repeat("a", 40)},
		Build: Build{GoVersion: "go1.27.3", Builder: Builder{Kind: "local", ID: "test"}}, Publisher: Publisher{Class: ClassLocalTest},
		Artifacts: []Artifact{{File: "cli_amd64.tar.gz", SHA256: strings.Repeat("b", 64)}}}
	f.Add(BuildProvenance(m))
	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, ProvenanceFile), data, 0o644)
		mm := *m
		mm.Documents = []Document{{Name: ProvenanceDocument, File: ProvenanceFile, SHA256: SHA256Hex(data)}}
		if _, err := CheckProvenance(dir, &mm, &TrustPolicy{}); err == nil {
			var st Statement
			json.Unmarshal(data, &st)
			if len(st.Subject) != 1 || st.Subject[0].Digest["sha256"] != strings.Repeat("b", 64) {
				t.Fatalf("accepted provenance that does not name the artifact: %s", data)
			}
		}
	})
}
