//go:build linux

package cli

import (
	"fmt"

	"syscall"
)

// Linux prctl options from linux/prctl.h. The edge commands link only
// the standard library and their own narrow packages.
const (
	prGetDumpable = 3
	prSetDumpable = 4
)

// DisableCoreDump turns off dumpability on the current observing process.
// A kernel core pipe can ignore RLIMIT_CORE, so read back the per-process flag.
func DisableCoreDump() error {
	if _, _, err := syscall.Syscall6(syscall.SYS_PRCTL, prSetDumpable, 0, 0, 0, 0, 0); err != 0 {
		return fmt.Errorf("disable observing process core dumps: %w", err)
	}
	value, _, err := syscall.Syscall6(syscall.SYS_PRCTL, prGetDumpable, 0, 0, 0, 0, 0)
	if err != 0 {
		return fmt.Errorf("verify observing process core dump protection: %w", err)
	}
	if value != 0 {
		return fmt.Errorf("observing process remains dumpable")
	}
	return nil
}
