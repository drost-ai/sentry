//go:build darwin

package cli

import (
	"fmt"

	"syscall"
)

// DisableCoreDump stops core files for the native development process.
func DisableCoreDump() error {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		return fmt.Errorf("disable observing process core dumps: %w", err)
	}
	return nil
}
