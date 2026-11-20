package localctl

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	sizing "github.com/drost-ai/sentry/internal/platform/sizing/contract"
)

// ReadCapturePhysicalAllocation reads shared reserves and the reviewed
// device grouping for the capture-plan command.
func ReadCapturePhysicalAllocation(path string) (sizing.PhysicalAllocation, error) {
	return readPlacementDocument[sizing.PhysicalAllocation](path)
}

func captureDirectReserves(targets []captureTarget) map[string]uint64 {
	reserves := map[string]uint64{}
	for _, target := range targets {
		if target.RequiredBytes > 0 {
			reserves[target.Role] = target.RequiredBytes
		}
	}
	return reserves
}

// validateCaptureAllocations assigns a role to one reserve, and normalizes
// device and reserve groups for binding them to the reviewed plan.
func validateCaptureAllocations(targets []captureTarget, direct map[string]uint64, allocation *sizing.PhysicalAllocation) (*sizing.PhysicalAllocation, error) {
	roles := map[string]bool{}
	for _, target := range targets {
		if roles[target.Role] {
			return nil, fmt.Errorf("duplicate capture target role %s", target.Role)
		}
		roles[target.Role] = true
	}
	charged := map[string]bool{}
	for role, bytes := range direct {
		if !roles[role] || bytes == 0 {
			return nil, fmt.Errorf("invalid capture placement amount for %s", role)
		}
		charged[role] = true
	}
	var normalized *sizing.PhysicalAllocation
	if allocation != nil {
		normalized = &sizing.PhysicalAllocation{}
		device := map[string]int{}
		for i, group := range allocation.DeviceGroups {
			if len(group) == 0 {
				return nil, errors.New("capture device groups must not be empty")
			}
			members := slices.Clone(group)
			slices.Sort(members)
			for _, role := range members {
				if !roles[role] || device[role] != 0 {
					return nil, fmt.Errorf("capture device layout repeats or does not recognize %s", role)
				}
				device[role] = i + 1
			}
			normalized.DeviceGroups = append(normalized.DeviceGroups, members)
		}
		if len(device) != len(roles) {
			return nil, errors.New("capture device layout must cover all measured roles")
		}
		for _, group := range allocation.Groups {
			if len(group.Roles) < 2 || group.ReserveBytes == 0 {
				return nil, errors.New("a shared capture reserve needs at least two roles and a positive amount")
			}
			members := slices.Clone(group.Roles)
			slices.Sort(members)
			firstDevice := device[members[0]]
			for _, role := range members {
				if !roles[role] || charged[role] {
					return nil, fmt.Errorf("capture reserve repeats or does not recognize %s", role)
				}
				if device[role] != firstDevice {
					return nil, fmt.Errorf("shared capture reserve for %s spans reviewed devices", strings.Join(members, ", "))
				}
				charged[role] = true
			}
			normalized.Groups = append(normalized.Groups, sizing.PhysicalAllocationGroup{Roles: members, ReserveBytes: group.ReserveBytes})
		}
		slices.SortFunc(normalized.DeviceGroups, func(a, b []string) int { return strings.Compare(a[0], b[0]) })
		slices.SortFunc(normalized.Groups, func(a, b sizing.PhysicalAllocationGroup) int {
			return strings.Compare(a.Roles[0], b.Roles[0])
		})
	}
	for _, target := range targets {
		if !charged[target.Role] {
			return nil, fmt.Errorf("review a positive planning amount for %s", target.Role)
		}
	}
	return normalized, nil
}

func addCaptureReserve(device *StorageFilesystem, bytes uint64) error {
	if bytes > math.MaxUint64-device.RequiredBytes {
		return errors.New("capture placement bytes overflow on a shared device")
	}
	device.RequiredBytes += bytes
	return nil
}

func applyCaptureSharedReserves(plan CapturePlan, measured []captureMeasuredTarget, devices map[string]*StorageFilesystem) error {
	if plan.PhysicalAllocation == nil {
		return nil
	}
	allocation, err := validateCaptureAllocations(plan.Targets, captureDirectReserves(plan.Targets), plan.PhysicalAllocation)
	if err != nil {
		return err
	}
	roleDevice := map[string]string{}
	for _, target := range measured {
		roleDevice[target.Role] = target.Device
	}
	matched := map[string]bool{}
	for _, group := range allocation.DeviceGroups {
		first := roleDevice[group[0]]
		if first == "" || devices[first] == nil || matched[first] {
			return errors.New("capture device layout differs from the reviewed allocation")
		}
		for _, role := range group {
			if roleDevice[role] != first {
				return fmt.Errorf("capture roles %s do not share the reviewed device", strings.Join(group, ", "))
			}
		}
		matched[first] = true
	}
	for _, group := range allocation.Groups {
		if err := addCaptureReserve(devices[roleDevice[group.Roles[0]]], group.ReserveBytes); err != nil {
			return err
		}
	}
	return nil
}
