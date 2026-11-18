//go:build linux

package observeprivacy

import (
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCoreProtectionChangesEffectiveProcessPolicy(t *testing.T) {
	if os.Getenv("SENTRY_TEST_CORE_CHILD") == "1" {
		if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
			t.Fatal(err)
		}
		if err := DisableCoreDump(); err != nil {
			t.Fatal(err)
		}
		value, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		if err != nil || value != 0 {
			t.Fatalf("dumpability is %d after protection: %v", value, err)
		}
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCoreProtectionChangesEffectiveProcessPolicy$")
	cmd.Env = append(os.Environ(), "SENTRY_TEST_CORE_CHILD=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated process core check: %v\n%s", err, out)
	}
}
