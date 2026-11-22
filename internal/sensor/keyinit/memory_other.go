//go:build !linux

package keyinit

import "errors"

func requireMemory(string) error {
	return errors.New("audit spool key staging requires a Linux memory-backed volume")
}
