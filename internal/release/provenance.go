package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Build provenance (E04 CP-12). Every release carries an in-toto
// Statement v1 with a SLSA v1 provenance predicate (document
// build-provenance) naming each installable artifact by digest, the source
// commit, the toolchain and flags, and the builder. Its integrity comes
// from the manifest signature that binds it; it is the same statement a
// hosted workflow attests with its own identity. A locally signed release
// therefore carries provenance but no hosted attestation, and reports say
// so.
const (
	ProvenanceDocument  = "build-provenance"
	ProvenanceFile      = "build-provenance.intoto.json"
	StatementType       = "https://in-toto.io/Statement/v1"
	ProvenancePredicate = "https://slsa.dev/provenance/v1"
	ProvenanceBuildType = "https://github.com/drost-ai/sentry/blob/main/docs/release-artifacts.md#build-provenance"
)

// Statement is an in-toto statement with a SLSA provenance predicate.
type Statement struct {
	Type          string     `json:"_type"`
	Subject       []Subject  `json:"subject"`
	PredicateType string     `json:"predicateType"`
	Predicate     Provenance `json:"predicate"`
}

// Subject is one artifact by digest.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Provenance is the SLSA v1 predicate.
type Provenance struct {
	BuildDefinition BuildDefinition `json:"buildDefinition"`
	RunDetails      RunDetails      `json:"runDetails"`
}

// BuildDefinition says what was built from what.
type BuildDefinition struct {
	BuildType            string               `json:"buildType"`
	ExternalParameters   map[string]any       `json:"externalParameters"`
	InternalParameters   map[string]any       `json:"internalParameters"`
	ResolvedDependencies []ResourceDescriptor `json:"resolvedDependencies"`
}

// ResourceDescriptor names an input.
type ResourceDescriptor struct {
	URI    string            `json:"uri"`
	Digest map[string]string `json:"digest,omitempty"`
}

// RunDetails names the builder.
type RunDetails struct {
	Builder  ProvenanceBuilder `json:"builder"`
	Metadata map[string]string `json:"metadata"`
}

// ProvenanceBuilder is the builder identity.
type ProvenanceBuilder struct {
	ID string `json:"id"`
}

// BuildProvenance derives the statement of a manifest (deterministic).
func BuildProvenance(m *Manifest) []byte {
	var subjects []Subject
	for _, a := range m.Artifacts {
		subjects = append(subjects, Subject{Name: a.File, Digest: map[string]string{"sha256": a.SHA256}})
	}
	sort.Slice(subjects, func(i, j int) bool { return subjects[i].Name < subjects[j].Name })
	st := Statement{Type: StatementType, Subject: subjects, PredicateType: ProvenancePredicate, Predicate: Provenance{
		BuildDefinition: BuildDefinition{BuildType: ProvenanceBuildType,
			ExternalParameters: map[string]any{"version": m.Version, "channel": m.Channel, "class": m.Publisher.Class, "publisher": m.Publisher.ID, "upgrade_from": m.Compatibility.UpgradeFrom},
			InternalParameters: map[string]any{"go_version": m.Build.GoVersion, "flags": m.Build.Flags, "reproducible": m.Build.Reproducible, "tree_clean": m.Source.TreeClean},
			ResolvedDependencies: []ResourceDescriptor{
				{URI: "git+" + m.Source.Repository + "@" + m.Source.Commit, Digest: map[string]string{"gitCommit": m.Source.Commit}},
				{URI: "pkg:golang/toolchain@" + m.Build.GoVersion},
			}},
		RunDetails: RunDetails{Builder: ProvenanceBuilder{ID: BuilderURI(m.Build.Builder)}, Metadata: map[string]string{"invocationId": m.Version + "@" + m.Source.Commit}},
	}}
	data, _ := json.MarshalIndent(st, "", "  ")
	return append(data, '\n')
}

// BuilderURI is the provenance builder id of a manifest builder.
func BuilderURI(b Builder) string { return b.Kind + ":" + strings.TrimPrefix(b.ID, b.Kind+":") }

// CheckProvenance verifies a release's provenance document against its
// signed manifest: exactly the manifest's artifacts by digest, its source
// commit and its builder. A release without one is refused when the policy
// requires provenance.
func CheckProvenance(dir string, m *Manifest, policy *TrustPolicy) (string, error) {
	doc, ok := m.Document(ProvenanceDocument)
	if !ok {
		if policy.RequireProvenance {
			return "", errors.New("the trust policy requires build provenance and this release carries none")
		}
		return "none (release predates build provenance)", nil
	}
	data, err := os.ReadFile(filepath.Join(dir, doc.File))
	if err != nil {
		return "", err
	}
	if SHA256Hex(data) != doc.SHA256 {
		return "", fmt.Errorf("%s does not match the signed manifest", doc.File)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var st Statement
	if err := dec.Decode(&st); err != nil {
		return "", fmt.Errorf("build provenance: %w", err)
	}
	if st.Type != StatementType || st.PredicateType != ProvenancePredicate || st.Predicate.BuildDefinition.BuildType != ProvenanceBuildType {
		return "", errors.New("build provenance is not a drost-sentry SLSA v1 statement")
	}
	want := map[string]string{}
	for _, a := range m.Artifacts {
		want[a.File] = a.SHA256
	}
	if len(st.Subject) != len(want) {
		return "", fmt.Errorf("build provenance names %d artifacts, the manifest %d", len(st.Subject), len(want))
	}
	for _, s := range st.Subject {
		if want[s.Name] == "" || s.Digest["sha256"] != want[s.Name] {
			return "", fmt.Errorf("build provenance subject %s does not match the manifest's artifact", s.Name)
		}
	}
	commitOK := false
	for _, d := range st.Predicate.BuildDefinition.ResolvedDependencies {
		commitOK = commitOK || (d.Digest["gitCommit"] == m.Source.Commit && strings.HasPrefix(d.URI, "git+"+m.Source.Repository+"@"))
	}
	if !commitOK {
		return "", errors.New("build provenance does not name the manifest's source commit")
	}
	if st.Predicate.RunDetails.Builder.ID != BuilderURI(m.Build.Builder) {
		return "", fmt.Errorf("build provenance builder %q is not the manifest's %q", st.Predicate.RunDetails.Builder.ID, BuilderURI(m.Build.Builder))
	}
	return "SLSA v1 provenance consistent with the signed manifest (" + fmt.Sprint(len(st.Subject)) + " artifacts, commit " + short(m.Source.Commit) + ", builder " + BuilderURI(m.Build.Builder) + ")", nil
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// builderAllowed reports whether a publisher's builder allow-list admits
// a builder ("" list: any builder of the classes the publisher may sign).
// Entries match the builder URI exactly or, ending in "*", by prefix.
func builderAllowed(allowed []string, b Builder) bool {
	if len(allowed) == 0 {
		return true
	}
	uri := BuilderURI(b)
	for _, a := range allowed {
		if p, ok := strings.CutSuffix(a, "*"); ok && strings.HasPrefix(uri, p) || a == uri {
			return true
		}
	}
	return false
}
