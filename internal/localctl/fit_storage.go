package localctl

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const fitStorageProtocol = "sentry-synced-device-probe-v1"

type fitStorageSample struct {
	Protocol          string `json:"protocol"`
	BackingSHA256     string `json:"backing_sha256"`
	SyncedBytesPerSec uint64 `json:"synced_bytes_per_second"`
	SmallSyncP95NS    uint64 `json:"small_sync_p95_ns"`
}

type sizingFitDevice struct {
	Roles               []string         `json:"roles"`
	FitSampleSHA256     string           `json:"fit_sample_sha256"`
	HoldoutSampleSHA256 string           `json:"holdout_sample_sha256"`
	Fit                 fitStorageSample `json:"fit"`
	Holdout             fitStorageSample `json:"holdout"`
}

var errUnmeasuredFitStorage = errors.New("storage backing or performance is outside the qualified class")

func storageRoleKey(roles []string) string {
	keys := slices.Clone(roles)
	slices.Sort(keys)
	return strings.Join(keys, ",")
}

func checkedFitStorage(fit sizingFitCalibration) (map[string]sizingFitDevice, error) {
	devices := make(map[string]sizingFitDevice, len(fit.StorageDevices))
	for _, row := range fit.StorageDevices {
		key := storageRoleKey(row.Roles)
		if key == "" || len(devices[key].Roles) != 0 || !captureDigest(row.FitSampleSHA256) ||
			!captureDigest(row.HoldoutSampleSHA256) || row.FitSampleSHA256 == row.HoldoutSampleSHA256 ||
			row.Fit.Protocol != fitStorageProtocol || row.Holdout.Protocol != fitStorageProtocol ||
			!captureDigest(row.Fit.BackingSHA256) || row.Fit.BackingSHA256 != row.Holdout.BackingSHA256 ||
			row.Fit.SyncedBytesPerSec == 0 || row.Holdout.SyncedBytesPerSec == 0 ||
			row.Fit.SmallSyncP95NS == 0 || row.Holdout.SmallSyncP95NS == 0 {
			return nil, errUnmeasuredFitStorage
		}
		devices[key] = row
	}
	if len(devices) != len(fit.DeviceGroups) {
		return nil, errUnmeasuredFitStorage
	}
	for _, roles := range fit.DeviceGroups {
		if _, ok := devices[storageRoleKey(roles)]; !ok {
			return nil, errUnmeasuredFitStorage
		}
	}
	return devices, nil
}

func matchFitStorageSample(ref sizingFitDevice, actual fitStorageSample) bool {
	return actual.Protocol == fitStorageProtocol && actual.BackingSHA256 == ref.Fit.BackingSHA256 &&
		actual.SyncedBytesPerSec >= min(ref.Fit.SyncedBytesPerSec, ref.Holdout.SyncedBytesPerSec) &&
		actual.SmallSyncP95NS <= max(ref.Fit.SmallSyncP95NS, ref.Holdout.SmallSyncP95NS)
}

// Verify each current device once, on an already verified writable target.
// Samples and identity hashes contain no volume serial, UUID or host file path.
func measureAcceptedStorage(ctx context.Context, plan CapturePlan, placement CapturePlacement, fit sizingFitCalibration) error {
	devices, err := checkedFitStorage(fit)
	if err != nil {
		return err
	}
	targets := make(map[string]captureTarget, len(plan.Targets))
	for _, target := range plan.Targets {
		targets[target.Role] = target
	}
	for _, fs := range placement.Filesystems {
		reviewed, ok := devices[storageRoleKey(fs.Roles)]
		if !ok {
			return errUnmeasuredFitStorage
		}
		paths := make([]captureMeasuredTarget, 0, len(fs.Roles))
		for _, target := range placement.Binding.Targets {
			// Probe installer-owned binds. An unprobeable device stays in
			// observation rather than escalating or opening PGDATA.
			if target.Device == fs.Device && targets[target.Role].Writable && target.Volume == "" {
				paths = append(paths, target)
			}
		}
		var actual fitStorageSample
		var measured bool
		for _, target := range paths {
			actual, err = sampleFitStorage(ctx, target)
			if err == nil {
				measured = true
				break
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !errors.Is(err, errUnmeasuredFitStorage) {
				return err
			}
		}
		if !measured || !matchFitStorageSample(reviewed, actual) {
			return fmt.Errorf("%w for %s", errUnmeasuredFitStorage, storageRoleKey(fs.Roles))
		}
	}
	return nil
}
