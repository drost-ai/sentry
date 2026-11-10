package q01bench

import (
	"bytes"
	"github.com/drost-ai/sentry/internal/testenv"
	"os"
	"path/filepath"
	"testing"
)

// A retained SQL catalog without its sealing keys is not a replayable snapshot.
// Exercise real fixture setup/shutdown and testing's child cleanup boundary.
func TestForensicFixtureStateSurvivesChildCleanupWithOriginalKeys(t *testing.T) {
	for _, keep := range []bool{false, true} {
		var dir string
		var original []byte
		t.Run(map[bool]string{false: "default", true: "retained"}[keep], func(t *testing.T) {
			e := testenv.Start(t, testenv.Options{Catalog: "bbolt", NoGateway: true, PreserveState: keep})
			dir = e.Dir
			var err error
			original, err = os.ReadFile(filepath.Join(dir, "secrets", "platform.key"))
			if err != nil {
				t.Fatal(err)
			}
		})
		if !keep {
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatal("default fixture cleanup changed", err)
			}
			continue
		}
		defer os.RemoveAll(dir) // only this test's unique newly-created fixture
		got, err := os.ReadFile(filepath.Join(dir, "secrets", "platform.key"))
		if err != nil || !bytes.Equal(got, original) {
			t.Fatal("retained catalog lost original sealing key", err)
		}
		info, err := os.Stat(dir)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatal("retained fixture is not owner-only", info, err)
		}
	}
}
