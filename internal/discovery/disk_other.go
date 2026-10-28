//go:build !linux

package discovery

import "errors"

// freeGiB is measured only on Linux hosts; the engine's root directory is
// not visible from other hosts.
func freeGiB(string) (float64, error) { return 0, errors.New("not measured on this host") }
