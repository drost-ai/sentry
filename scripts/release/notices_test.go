package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/drost-ai/sentry/internal/release"
)

func TestModuleNoticesPreservesReviewedSubpackageAttribution(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"LICENSE":              "module terms",
		"NOTICE.txt":           "module attribution",
		"internal/lib/LICENSE": "upstream terms and original attribution",
		"examples/LICENSE":     "example-specific terms",
	} {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const key = "example.org/project@v1.0.0"
	upstream := release.Content{Path: "internal/lib/LICENSE", SHA256: sha([]byte("upstream terms and original attribution"))}
	for _, test := range []struct {
		name      string
		extra     []release.Content
		wantCount int
	}{
		{"module only", nil, 2},
		{"linked upstream package", []release.Content{upstream}, 3},
		{"changed upstream notice", []release.Content{{Path: upstream.Path, SHA256: sha([]byte("other"))}}, 0},
		{"absent upstream file", []release.Content{{Path: "absent/LICENSE", SHA256: upstream.SHA256}}, 0},
		{"escaping module", []release.Content{{Path: "../LICENSE", SHA256: upstream.SHA256}}, 0},
		{"repeated path", []release.Content{upstream, upstream}, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := moduleNotices(dir, key, test.extra)
			if test.wantCount == 0 {
				if err == nil || len(got) != 0 {
					t.Fatalf("accepted invalid inventory: %v", got)
				}
				return
			}
			if err != nil || len(got) != test.wantCount {
				t.Fatalf("got %d members, err %v", len(got), err)
			}
			for _, member := range got {
				const prefix = "licenses/example.org_project@v1.0.0/"
				switch member.Path {
				case prefix + "LICENSE", prefix + "NOTICE.txt":
				case prefix + "internal/lib/LICENSE":
					if test.wantCount != 3 || sha(member.Data) != upstream.SHA256 {
						t.Fatalf("wrong upstream notice: %q", member.Data)
					}
				default:
					t.Fatalf("unexpected notice %q", member.Path)
				}
			}
		})
	}
}
