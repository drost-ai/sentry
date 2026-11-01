package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The bbolt development limit derives from the memory the process may use
// (KS-19 second review): in a container the host's memory is no budget,
// so a cgroup memory limit on the process's cgroup or any ancestor caps
// it (cgroup v2 and v1); without either, the fallback applies.
func TestMemoryBudgetHonoursCgroupLimits(t *testing.T) {
	const host = 64 << 30
	meminfo := "MemTotal:       67108864 kB\nMemFree:         1000 kB\n"
	for name, tc := range map[string]struct {
		files map[string]string
		want  int64
		basis string
	}{
		"host only": {files: map[string]string{"proc/meminfo": meminfo}, want: host, basis: "the host's memory"},
		"v2 container": {files: map[string]string{"proc/meminfo": meminfo, "proc/self/cgroup": "0::/\n",
			"sys/fs/cgroup/memory.max": "8589934592\n"}, want: 8 << 30, basis: "/sys/fs/cgroup/memory.max"},
		"v2 unlimited": {files: map[string]string{"proc/meminfo": meminfo, "proc/self/cgroup": "0::/\n",
			"sys/fs/cgroup/memory.max": "max\n"}, want: host, basis: "the host's memory"},
		"v2 ancestor tighter": {files: map[string]string{"proc/meminfo": meminfo, "proc/self/cgroup": "0::/kubepods/burstable/pod1/ctr\n",
			"sys/fs/cgroup/kubepods/burstable/pod1/ctr/memory.max": "max\n",
			"sys/fs/cgroup/kubepods/burstable/pod1/memory.max":     "4294967296\n",
			"sys/fs/cgroup/kubepods/memory.max":                    "34359738368\n"}, want: 4 << 30, basis: "/sys/fs/cgroup/kubepods/burstable/pod1/memory.max"},
		"v1 container": {files: map[string]string{"proc/meminfo": meminfo, "proc/self/cgroup": "12:cpu,cpuacct:/docker/abc\n4:memory:/docker/abc\n",
			"sys/fs/cgroup/memory/memory.limit_in_bytes": "2147483648\n"}, want: 2 << 30, basis: "/sys/fs/cgroup/memory/memory.limit_in_bytes"},
		"v1 unlimited": {files: map[string]string{"proc/meminfo": meminfo, "proc/self/cgroup": "4:memory:/\n",
			"sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712\n"}, want: host, basis: "the host's memory"},
		"limit above host": {files: map[string]string{"proc/meminfo": meminfo, "proc/self/cgroup": "0::/\n",
			"sys/fs/cgroup/memory.max": "137438953472\n"}, want: host, basis: "the host's memory"},
		"cgroup only":      {files: map[string]string{"proc/self/cgroup": "0::/\n", "sys/fs/cgroup/memory.max": "1073741824\n"}, want: 1 << 30, basis: "/sys/fs/cgroup/memory.max"},
		"nothing readable": {files: map[string]string{}, want: 0},
		"unlimited only": {files: map[string]string{"proc/self/cgroup": "4:memory:/\n0::/\n",
			"sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712\n", "sys/fs/cgroup/memory.max": "max\n"}, want: 0},
	} {
		root := t.TempDir()
		for path, data := range tc.files {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, path), []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		got, basis := memoryBudget(root)
		if got != tc.want || !strings.Contains(basis, tc.basis) {
			t.Errorf("%s: %d (%s), want %d (%s)", name, got, basis, tc.want, tc.basis)
		}
	}
}
