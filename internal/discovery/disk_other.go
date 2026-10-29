//go:build !linux && !darwin

package discovery

import "errors"

// FreeGiB is measured only on Linux hosts; the engine's root directory is
// not visible from other hosts.
func FreeGiB(string) (float64, error) { return 0, errors.New("not measured on this host") }
