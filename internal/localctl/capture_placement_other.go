//go:build !linux

package localctl

import (
	"context"
	"errors"
)

func inspectInactiveCapturePath(string, bool) (captureMeasuredTarget, StorageFilesystem, error) {
	return captureMeasuredTarget{}, StorageFilesystem{}, errors.New("inactive capture placement requires native Linux")
}

func inspectCaptureSlice(context.Context, string) (captureSlice, error) {
	return captureSlice{}, errors.New("effective capture slice verification requires native Linux")
}

func verifyCaptureProcessSlice(int, string) error {
	return errors.New("staged process placement requires native Linux")
}
