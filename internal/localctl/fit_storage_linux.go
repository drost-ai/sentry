package localctl

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Storage samples use an anonymous 16 MiB file on the reviewed Linux mount:
// four synced 4 MiB writes and 32 synced 4 KiB overwrites. Unsupported
// anonymous files or an unfamiliar backing identity confer no fit credit.
func sampleFitStorage(ctx context.Context, target captureMeasuredTarget) (fitStorageSample, error) {
	parent, err := unix.Open(target.Path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fitStorageSample{}, errUnmeasuredFitStorage
	}
	defer unix.Close(parent)
	var info unix.Statx_t
	if err := unix.Statx(parent, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &info); err != nil ||
		info.Mask&(unix.STATX_INO|unix.STATX_MNT_ID) != unix.STATX_INO|unix.STATX_MNT_ID ||
		info.Mnt_id != target.MountID || info.Ino != target.Inode ||
		fmt.Sprintf("%d:%d", info.Dev_major, info.Dev_minor) != target.Device {
		return fitStorageSample{}, errUnmeasuredFitStorage
	}
	backing, err := fitLinuxBacking(parent, target.Device)
	if err != nil {
		return fitStorageSample{}, err
	}
	fd, err := unix.Openat(parent, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return fitStorageSample{}, errUnmeasuredFitStorage
	}
	file := os.NewFile(uintptr(fd), "capture-storage-probe")
	defer file.Close()

	const block, blocks = 4 << 20, 4
	payload := make([]byte, block*blocks)
	if _, err := rand.Read(payload); err != nil {
		return fitStorageSample{}, err
	}
	syncWrite := func(offset int64, data []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if n, err := file.WriteAt(data, offset); err != nil || n != len(data) {
			return errors.Join(io.ErrShortWrite, err)
		}
		return unix.Fdatasync(fd)
	}
	start := time.Now()
	for i := range blocks {
		if err := syncWrite(int64(i*block), payload[i*block:(i+1)*block]); err != nil {
			return fitStorageSample{}, err
		}
	}
	elapsed := max(1, time.Since(start).Nanoseconds())
	latencies := make([]uint64, 32)
	for i := range latencies {
		start := time.Now()
		if err := syncWrite(int64(i*(4<<10)), payload[i*(4<<10):(i+1)*(4<<10)]); err != nil {
			return fitStorageSample{}, err
		}
		latencies[i] = uint64(max(1, time.Since(start).Nanoseconds()))
	}
	slices.Sort(latencies)
	return fitStorageSample{Protocol: fitStorageProtocol, BackingSHA256: backing,
		SyncedBytesPerSec: uint64(block*blocks) * 1_000_000_000 / uint64(elapsed),
		SmallSyncP95NS:    latencies[30]}, nil
}

func fitLinuxBacking(fd int, device string) (string, error) {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil || fs.Type != unix.EXT4_SUPER_MAGIC {
		return "", errUnmeasuredFitStorage
	}
	block, err := filepath.EvalSymlinks(filepath.Join("/sys/dev/block", device))
	if err != nil || !strings.HasPrefix(block, "/sys/devices/") {
		return "", errUnmeasuredFitStorage
	}
	if _, err := os.Stat(filepath.Join(block, "partition")); err == nil {
		block = filepath.Dir(block)
	}
	names := []string{"device/vendor", "device/model", "queue/rotational", "queue/logical_block_size", "queue/physical_block_size"}
	identity := []string{"ext4"}
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(block, name))
		if err != nil || len(data) == 0 || len(data) > 128 {
			return "", errUnmeasuredFitStorage
		}
		identity = append(identity, strings.TrimSpace(string(data)))
	}
	if identity[1] == "" || identity[2] == "" {
		return "", errUnmeasuredFitStorage
	}
	return sha256Hex(renderJSON(identity)), nil
}
