//go:build linux

package localctl

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInactiveCapturePathMeasuresRealLinuxMountAndRejectsAliases(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "target")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	measured, disk, err := inspectInactiveCapturePath(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if measured.Path != path || measured.Device == "" || measured.MountID == 0 || measured.Inode == 0 || disk.Device != measured.Device || disk.TotalBytes == 0 {
		t.Fatalf("incomplete Linux placement identity: %+v %+v", measured, disk)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(path, alias); err != nil {
		t.Fatal(err)
	}
	if _, _, err := inspectInactiveCapturePath(alias, true); err == nil {
		t.Fatal("accepted a symlink as capture storage")
	}
	dangling := filepath.Join(root, "dangling")
	if err := os.Symlink(filepath.Join(root, "absent"), dangling); err != nil {
		t.Fatal(err)
	}
	if _, _, err := inspectInactiveCapturePath(dangling, true); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dangling directory link must be refused, got %v", err)
	}
	if _, _, err := inspectInactiveCapturePath(filepath.Join(root, "absent"), true); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a genuinely absent child must be distinguishable, got %v", err)
	}
}

func TestEffectiveCaptureSliceChecksParentQuotaAndSwap(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Join(root, "sentry.slice")
	leaf := filepath.Join(parent, "sentry-first.slice")
	if err := os.MkdirAll(leaf, 0700); err != nil {
		t.Fatal(err)
	}
	put := func(dir, name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{parent, leaf} {
		put(dir, "cpu.max", "400000 100000")
		put(dir, "memory.max", "8589934592")
		put(dir, "memory.high", "max")
	}
	put(leaf, "memory.swap.max", "0")
	put(leaf, "cpuset.cpus.effective", "0-3,7")
	cgroup := "/sentry.slice/sentry-first.slice"
	if got, err := readEffectiveCaptureSlice(root, cgroup); err != nil || got.CPUQuota != 400000 ||
		got.MemoryMax != 8<<30 || got.SwapMax != 0 || got.Inode == 0 {
		t.Fatalf("effective limits: %+v %v", got, err)
	}
	put(parent, "cpu.max", "350000 100000")
	if _, err := readEffectiveCaptureSlice(root, cgroup); err == nil || !strings.Contains(err.Error(), "four CPUs") {
		t.Fatalf("inherited smaller quota was accepted: %v", err)
	}
	put(parent, "cpu.max", "400000 100000")
	put(parent, "memory.high", "4294967296")
	if _, err := readEffectiveCaptureSlice(root, cgroup); err == nil || !strings.Contains(err.Error(), "throttle below") {
		t.Fatalf("an inherited lower memory throttle was accepted: %v", err)
	}
	put(parent, "memory.high", "max")
	put(leaf, "memory.swap.max", "max")
	if _, err := readEffectiveCaptureSlice(root, cgroup); err == nil || !strings.Contains(err.Error(), "zero swap") {
		t.Fatalf("an unbounded swap allowance was accepted: %v", err)
	}
}
