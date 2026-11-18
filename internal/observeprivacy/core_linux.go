//go:build linux

package observeprivacy

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// DisableCoreDump turns off dumpability on the current observing process.
// A kernel core pipe can ignore RLIMIT_CORE, so read back the per-process flag.
func DisableCoreDump() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("disable observing process core dumps: %w", err)
	}
	value, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return fmt.Errorf("verify observing process core dump protection: %w", err)
	}
	if value != 0 {
		return fmt.Errorf("observing process remains dumpable")
	}
	return nil
}
