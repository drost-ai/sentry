package localctl

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/drost-ai/sentry/internal/platform/sizing"
)

func TestCaptureSharedPhysicalBudgetsUseExactMeasuredLayout(t *testing.T) {
	p, old, opts := preparedCaptureFixture(t)
	// Engine and other product have measured aggregates. There is no
	// independent allocation to charge to one member path.
	for _, role := range []string{"docker", "containerd", "spool", "evidence_staging", "platform_state"} {
		delete(opts.RequiredBytes, role)
	}
	direct := maps.Clone(opts.RequiredBytes)
	standalone, err := BuildCapturePlan(p, old, opts)
	if err == nil || standalone != nil {
		t.Fatal("accepted missing role amounts without the measured aggregates")
	}
	var sharedDevice []string
	for _, role := range []string{"docker", "containerd", "postgresql_data", "postgresql_wal", "postgresql_socket", "spool",
		"platform_state", "evidence_blobs", "evidence_staging", "archive", "archive_staging", "frontdoor_state"} {
		sharedDevice = append(sharedDevice, role)
	}
	opts.PhysicalAllocation = &sizing.PhysicalAllocation{
		DeviceGroups: [][]string{sharedDevice, {"backup"}},
		Groups: []sizing.PhysicalAllocationGroup{
			{Roles: []string{"docker", "containerd"}, ReserveBytes: 25},
			{Roles: []string{"spool", "evidence_staging", "platform_state"}, ReserveBytes: 40},
		},
	}
	plan, err := BuildCapturePlan(p, old, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(captureDirectReserves(plan.Targets), direct) {
		t.Fatal("planning invented a per-path split")
	}
	if _, err := validateCapturePlan(p, old, *plan); err != nil {
		t.Fatalf("shared allocation did not survive the reviewed-plan recheck: %v", err)
	}
	if !slices.Equal(opts.PhysicalAllocation.Groups[0].Roles, []string{"docker", "containerd"}) {
		t.Fatal("canonical group ordering changed the review inputs")
	}

	measure := func(reassigned map[string]string) ([]captureMeasuredTarget, map[string]*StorageFilesystem) {
		var paths []captureMeasuredTarget
		devices := map[string]*StorageFilesystem{}
		for _, target := range plan.Targets {
			dev := "8:1"
			if target.Role == "backup" {
				dev = "8:2"
			}
			if picked := reassigned[target.Role]; picked != "" {
				dev = picked
			}
			paths = append(paths, captureMeasuredTarget{Role: target.Role, Device: dev})
			if devices[dev] == nil {
				devices[dev] = &StorageFilesystem{Device: dev}
			}
			devices[dev].RequiredBytes += target.RequiredBytes
		}
		return paths, devices
	}
	measured, devices := measure(nil)
	dataBefore, backupBefore := devices["8:1"].RequiredBytes, devices["8:2"].RequiredBytes
	if err := applyCaptureSharedReserves(*plan, measured, devices); err != nil ||
		devices["8:1"].RequiredBytes != dataBefore+25+40 ||
		devices["8:2"].RequiredBytes != backupBefore {
		t.Fatalf("shared reserves were charged incorrectly: %+v %v", devices, err)
	}
	for _, relocation := range []map[string]string{
		{"containerd": "8:2"}, // split a measured shared allocation
		{"backup": "8:1"},     // merge devices that the fit measured separately
	} {
		measured, devices = measure(relocation)
		if err := applyCaptureSharedReserves(*plan, measured, devices); err == nil {
			t.Fatalf("accepted a different physical layout: %v", relocation)
		}
	}

	report := sizing.Report{}
	report.ReferenceProvisioning.RoleReserveBytes = direct
	report.ReferenceProvisioning.PhysicalAllocation = opts.PhysicalAllocation
	floor := opts.MinimumDeviceFreeBytes
	report.ReferenceProvisioning.MinimumDeviceFreeBytes = &floor
	if err := verifyFittedCaptureBytes(*plan, report); err != nil {
		t.Fatal(err)
	}
	below := *plan
	held := *plan.PhysicalAllocation
	held.Groups = slices.Clone(held.Groups)
	held.Groups[0].ReserveBytes--
	below.PhysicalAllocation = &held
	if err := verifyFittedCaptureBytes(below, report); err == nil || !strings.Contains(err.Error(), "shared reserve") {
		t.Fatalf("lower shared reserve was accepted: %v", err)
	}
	opts.RequiredBytes["docker"] = 1
	if _, err := BuildCapturePlan(p, old, opts); err == nil || !strings.Contains(err.Error(), "repeats") {
		t.Fatalf("accepted a duplicate allocation for Docker: %v", err)
	}
}
