//go:build darwin

package observeprivacy

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// DisableCoreDump stops core files for the native development process.
func DisableCoreDump() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fmt.Errorf("disable observing process core dumps: %w", err)
	}
	return nil
}
