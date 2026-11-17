package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/release"
)

func TestRecordedEvaluationPackets(t *testing.T) {
	dir := filepath.Join("..", "..", "docs", "qualification", "m4-deployed")
	packets, err := filepath.Glob(filepath.Join(dir, "release-*"))
	if err != nil || len(packets) == 0 {
		t.Fatalf("locate evaluation packets: %v", err)
	}
	for _, packet := range packets {
		t.Run(filepath.Base(packet), func(t *testing.T) {
			policies, err := filepath.Glob(filepath.Join(packet, "*.trust-policy.json"))
			if err != nil || len(policies) != 1 {
				t.Fatalf("expected one recorded policy, got %v: %v", policies, err)
			}
			if err := verify(packet, policies[0]); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestEvaluationEvidenceRejectsMissingAndChangedInputs(t *testing.T) {
	packet := filepath.Join("..", "..", "docs", "qualification", "m4-deployed", "release-0.0.0-m4.e5a88bf")
	const policyName = "m4-e5a88bf.trust-policy.json"
	policy := filepath.Join(packet, policyName)
	for _, tc := range []struct{ name, alter, want string }{
		{"altered key", "publisher-key.pem", "differs from the trusted evaluation publisher"},
		{"altered manifest", release.ManifestFile, "signature does not verify"},
		{"missing input", release.SignatureFile, "no such file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			var checksums strings.Builder
			for _, name := range []string{release.ManifestFile, release.SignatureFile, "publisher-key.pem"} {
				if name == tc.alter && tc.name == "missing input" {
					checksums.WriteString(strings.Repeat("0", 64) + "  " + name + "\n")
					continue
				}
				data, err := os.ReadFile(filepath.Join(packet, name))
				if err != nil {
					t.Fatal(err)
				}
				if name == tc.alter {
					data = append(data, '\n')
				}
				if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
					t.Fatal(err)
				}
				checksums.WriteString(release.SHA256Hex(data) + "  " + name + "\n")
			}
			if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(checksums.String()), 0644); err != nil {
				t.Fatal(err)
			}
			if err := verify(dir, policy); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}
