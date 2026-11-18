//go:build !linux && !darwin

package observeprivacy

import "errors"

func DisableCoreDump() error {
	return errors.New("observing core dump protection is unavailable on this platform")
}
