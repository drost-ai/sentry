//go:build !linux

package localctl

import "errors"

func measureStorageFilesystem(string) (string, StorageFilesystem, error) {
	return "", StorageFilesystem{}, errors.New("capacity must be measured on the Linux Docker host")
}
