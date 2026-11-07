package q01bench

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCgroupResourceSampleIsBoundedAndFailsMissingCounters(t *testing.T) {
	fixture := map[string]string{
		"cpu.stat": "usage_usec 100\nuser_usec 60\nsystem_usec 40\nnr_periods 20\nnr_throttled 2\nthrottled_usec 30\n",
		"cpu.max":  "400000 100000\n", "memory.current": "12345\n", "memory.max": "8589934592\n", "memory.events": "oom 0\noom_kill 0\n",
	}
	for _, change := range []string{"valid", "missing", "duplicate", "negative", "quota", "period", "too_large"} {
		t.Run(change, func(t *testing.T) {
			root := t.TempDir()
			for name, value := range fixture {
				if err := os.WriteFile(filepath.Join(root, name), []byte(value), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			bad := ""
			switch change {
			case "missing":
				bad = "usage_usec 100\n"
			case "duplicate":
				bad = fixture["cpu.stat"] + "usage_usec 99\n"
			case "negative":
				bad = strings.Replace(fixture["cpu.stat"], "usage_usec 100", "usage_usec -1", 1)
			case "too_large":
				bad = strings.Repeat("x", 4097)
			case "quota", "period":
				value := "0 100000"
				if change == "period" {
					value = "400000 0"
				}
				if err := os.WriteFile(filepath.Join(root, "cpu.max"), []byte(value), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if bad != "" {
				if err := os.WriteFile(filepath.Join(root, "cpu.stat"), []byte(bad), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			s, err := readCgroupResources(root)
			if change != "valid" {
				if err == nil {
					t.Fatal("unreadable/incomplete resource sample accepted", s)
				}
				return
			}
			if err != nil || s.UsageUS != 100 || s.ThrottledUS != 30 || s.QuotaUS != 400000 || s.PeriodUS != 100000 || s.MemoryLimit != 8<<30 || s.MemoryBytes != 12345 || s.EndedAt.Before(s.StartedAt) {
				t.Fatal("incorrect resource sample", s, err)
			}
		})
	}
}

func TestCgroupDiagnosticsRequiresExplicitTimeline(t *testing.T) {
	agedTestEnvironment(t)
	t.Setenv("SENTRY_Q01_CGROUP_DIAG", "1")
	if _, err := loadConfig(); err == nil {
		t.Fatal("resource diagnostics without a timeline accepted")
	}
	t.Setenv("SENTRY_Q01_TIMELINE_SECONDS", "5")
	c, err := loadConfig()
	if err != nil || !c.CgroupDiagnostics {
		t.Fatal(c, err)
	}
	t.Setenv("SENTRY_Q01_CGROUP_DIAG", "invalid")
	if _, err := loadConfig(); err == nil {
		t.Fatal("invalid resource diagnostic option accepted")
	}
}
