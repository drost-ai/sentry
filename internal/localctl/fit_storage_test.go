package localctl

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestFitStorageRequiresBothMeasuredSamplesAndCurrentClass(t *testing.T) {
	class := strings.Repeat("a", 64)
	fit := sizingFitCalibration{
		DeviceGroups: [][]string{{"docker", "containerd"}},
		StorageDevices: []sizingFitDevice{{
			Roles: []string{"containerd", "docker"}, FitSampleSHA256: strings.Repeat("1", 64), HoldoutSampleSHA256: strings.Repeat("2", 64),
			Fit:     fitStorageSample{Protocol: fitStorageProtocol, BackingSHA256: class, SyncedBytesPerSec: 1000, SmallSyncP95NS: 300},
			Holdout: fitStorageSample{Protocol: fitStorageProtocol, BackingSHA256: class, SyncedBytesPerSec: 2000, SmallSyncP95NS: 400},
		}},
	}
	rows, err := checkedFitStorage(fit)
	if err != nil {
		t.Fatal(err)
	}
	approved := rows["containerd,docker"]
	actual := fitStorageSample{Protocol: fitStorageProtocol, BackingSHA256: class, SyncedBytesPerSec: 1500, SmallSyncP95NS: 350}
	if !matchFitStorageSample(approved, actual) {
		t.Fatal("measured class and admitted performance should match")
	}
	slow := actual
	slow.SyncedBytesPerSec = 999
	if matchFitStorageSample(approved, slow) {
		t.Fatal("accepted slower physical storage")
	}
	slow = actual
	slow.SmallSyncP95NS = 401
	if matchFitStorageSample(approved, slow) {
		t.Fatal("accepted worse small-sync latency")
	}
	foreign := actual
	foreign.BackingSHA256 = strings.Repeat("b", 64)
	if matchFitStorageSample(approved, foreign) {
		t.Fatal("accepted a different backing class")
	}
	fit.StorageDevices = nil
	if _, err := checkedFitStorage(fit); !errors.Is(err, errUnmeasuredFitStorage) {
		t.Fatal("unmeasured storage lost its indeterminate gate")
	}
}

// This native-only entry point lets the qualification principal measure a
// selected, already reviewed quota-bound bind with the identical probe.
// It has no production command or default path.
func TestNativeFitStorageSample(t *testing.T) {
	path := os.Getenv("SENTRY_NATIVE_FIT_STORAGE_PATH")
	if path == "" {
		t.Skip("run only against an expressly reviewed local backing device")
	}
	target, _, err := inspectInactiveCapturePath(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if target.Device != os.Getenv("SENTRY_NATIVE_FIT_STORAGE_DEVICE") {
		t.Fatal("measurement path is outside the reviewed block device")
	}
	result, err := sampleFitStorage(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println(string(raw))
}
