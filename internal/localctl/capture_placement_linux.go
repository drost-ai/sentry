//go:build linux

package localctl

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func inspectInactiveCapturePath(path string, writable bool) (captureMeasuredTarget, StorageFilesystem, error) {
	var out captureMeasuredTarget
	if !filepath.IsAbs(path) {
		return out, StorageFilesystem{}, errors.New("inactive target must be absolute")
	}
	path = filepath.Clean(path)
	parent := filepath.Dir(path)
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return out, StorageFilesystem{}, err
	}
	if resolvedParent != parent {
		return out, StorageFilesystem{}, errors.New("inactive target uses a symlink")
	}
	// Open the final component without following symlinks so a dangling
	// pg_wal link is refused rather than mistaken for an absent directory.
	fd, err := unix.Open(path, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return out, StorageFilesystem{}, err
	}
	defer unix.Close(fd)
	var disk unix.Statfs_t
	var identity unix.Statx_t
	if err := unix.Fstatfs(fd, &disk); err != nil {
		return out, StorageFilesystem{}, err
	}
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &identity); err != nil ||
		identity.Mask&unix.STATX_MNT_ID == 0 || identity.Mnt_id == 0 || identity.Ino == 0 {
		return out, StorageFilesystem{}, errors.New("cannot verify target device and mount identity")
	}
	if writable && disk.Flags&unix.ST_RDONLY != 0 {
		return out, StorageFilesystem{}, errors.New("inactive target is on a read-only filesystem")
	}
	if disk.Bsize <= 0 || disk.Blocks > math.MaxUint64/uint64(disk.Bsize) ||
		disk.Bavail > disk.Blocks {
		return out, StorageFilesystem{}, errors.New("invalid filesystem byte counts")
	}
	device := fmt.Sprintf("%d:%d", identity.Dev_major, identity.Dev_minor)
	out = captureMeasuredTarget{Path: path, Device: device, Inode: identity.Ino, MountID: identity.Mnt_id}
	return out, StorageFilesystem{Device: device, TotalBytes: disk.Blocks * uint64(disk.Bsize),
		AvailableBytes: disk.Bavail * uint64(disk.Bsize)}, nil
}

func inspectCaptureSlice(ctx context.Context, unit string) (captureSlice, error) {
	cgroup, err := captureControlGroup(ctx, unit)
	if err != nil {
		return captureSlice{}, err
	}
	if !filepath.IsAbs(cgroup) || cgroup != filepath.Clean(cgroup) || filepath.Base(cgroup) != unit {
		return captureSlice{}, errors.New("systemd did not resolve the reviewed slice")
	}
	return readEffectiveCaptureSlice("/sys/fs/cgroup", cgroup)
}

func readEffectiveCaptureSlice(root, cgroup string) (captureSlice, error) {
	const requiredMem = 8 << 30
	control := filepath.Join(root, strings.TrimPrefix(cgroup, "/"))
	var info unix.Stat_t
	if err := unix.Stat(control, &info); err != nil || info.Mode&unix.S_IFMT != unix.S_IFDIR || info.Ino == 0 {
		return captureSlice{}, errors.New("reviewed capture slice does not exist")
	}
	result := captureSlice{Path: cgroup, Inode: info.Ino}
	for dir := control; dir != root; dir = filepath.Dir(dir) {
		cpu, err := os.ReadFile(filepath.Join(dir, "cpu.max"))
		fields := strings.Fields(string(cpu))
		if err != nil || len(fields) != 2 {
			return captureSlice{}, errors.New("cannot verify the effective capture CPU quota")
		}
		period, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || period == 0 || period > 1000000 {
			return captureSlice{}, errors.New("invalid capture CPU period")
		}
		if fields[0] == "max" {
			if dir == control {
				return captureSlice{}, errors.New("capture slice has no four-CPU quota")
			}
		} else {
			quota, err := strconv.ParseUint(fields[0], 10, 64)
			if err != nil || quota < period*4 || (dir == control && quota != period*4) {
				return captureSlice{}, errors.New("effective capture quota does not provide the reviewed four CPUs")
			}
			if dir == control {
				result.CPUQuota, result.CPUPeriod = quota, period
			}
		}
		mem, err := readCaptureCgroupLimit(dir, "memory.max")
		if err != nil || mem < requiredMem || (dir == control && mem != requiredMem) {
			return captureSlice{}, errors.New("effective capture memory does not provide the reviewed 8 GiB")
		}
		if dir == control {
			result.MemoryMax = mem
		}
		high, err := readCaptureCgroupLimit(dir, "memory.high")
		if err != nil || high < requiredMem {
			return captureSlice{}, errors.New("effective capture memory has a throttle below the reviewed 8 GiB")
		}
	}
	cpuset, err := os.ReadFile(filepath.Join(control, "cpuset.cpus.effective"))
	if err != nil || captureCPUCount(strings.TrimSpace(string(cpuset))) < 4 {
		return captureSlice{}, errors.New("effective capture CPU set has fewer than four CPUs")
	}
	result.EffectiveCPUs = strings.TrimSpace(string(cpuset))
	swap, err := readCaptureCgroupLimit(control, "memory.swap.max")
	if err != nil || swap != 0 {
		return captureSlice{}, errors.New("capture slice must have the reviewed zero swap limit")
	}
	result.SwapMax = swap
	return result, nil
}

func readCaptureCgroupLimit(dir, name string) (uint64, error) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return 0, err
	}
	value := strings.TrimSpace(string(b))
	if value == "max" {
		return math.MaxUint64, nil
	}
	return strconv.ParseUint(value, 10, 64)
}

func captureCPUCount(value string) uint64 {
	var count uint64
	var previous uint64
	for i, part := range strings.Split(value, ",") {
		a, b, ranged := strings.Cut(part, "-")
		first, err := strconv.ParseUint(a, 10, 32)
		if err != nil || (i > 0 && first <= previous) {
			return 0
		}
		last := first
		if ranged {
			last, err = strconv.ParseUint(b, 10, 32)
			if err != nil || last < first {
				return 0
			}
		}
		count += last - first + 1
		previous = last
	}
	return count
}

func verifyCaptureProcessSlice(pid int, slice string) error {
	if pid <= 1 || !filepath.IsAbs(slice) || slice != filepath.Clean(slice) || slice == "/" {
		return errors.New("staged process placement has no exact slice or PID")
	}
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return err
	}
	group, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "0::")
	if !ok || group != filepath.Clean(group) || !strings.HasPrefix(group, slice+"/") {
		return errors.New("staged process is outside the reviewed effective cgroup")
	}
	return nil
}
