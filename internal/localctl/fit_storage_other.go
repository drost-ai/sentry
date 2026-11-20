//go:build !linux

package localctl

import "context"

func sampleFitStorage(context.Context, captureMeasuredTarget) (fitStorageSample, error) {
	return fitStorageSample{}, errUnmeasuredFitStorage
}
